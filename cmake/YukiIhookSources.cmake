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

if(NOT DEFINED YUKIIHOOK_ENABLE_SYMBOL_HOOK OR YUKIIHOOK_ENABLE_SYMBOL_HOOK)
    list(APPEND YUKIIHOOK_SOURCES
        "${CMAKE_CURRENT_LIST_DIR}/../src/symbol/linker_monitor.cpp"
        "${CMAKE_CURRENT_LIST_DIR}/../src/symbol/symbol_hook.cpp"
    )
endif()

set(YUKIIHOOK_COMPILE_DEFINITIONS)
foreach(_yh_opt IN ITEMS
    YUKIIHOOK_ENABLE_SYMBOL_HOOK
    YUKIIHOOK_ENABLE_DEBUGDATA_XZ
    YUKIIHOOK_ENABLE_BACKTRACER
    YUKIIHOOK_ENABLE_PATTERN_SCAN
    YUKIIHOOK_ENABLE_LISTENER
    YUKIIHOOK_ENABLE_INSTRUMENT
    YUKIIHOOK_ENABLE_SLOT_INTERCEPTOR
    YUKIIHOOK_ENABLE_TRAP_FALLBACK
    YUKIIHOOK_ENABLE_SVE_PRESERVE
    YUKIIHOOK_ENABLE_RECORDER
    YUKIIHOOK_ENABLE_SIG_GUARD
    YUKIIHOOK_ENABLE_PTHREAD_TSD
    YUKIIHOOK_ENABLE_RAW_ATFORK)
    if(_yh_opt STREQUAL "YUKIIHOOK_ENABLE_DEBUGDATA_XZ" AND
       DEFINED YUKIIHOOK_ENABLE_SYMBOL_HOOK AND NOT YUKIIHOOK_ENABLE_SYMBOL_HOOK)
        list(APPEND YUKIIHOOK_COMPILE_DEFINITIONS "YUKIIHOOK_ENABLE_DEBUGDATA_XZ=0")
    elseif(_yh_opt STREQUAL "YUKIIHOOK_ENABLE_TRAP_FALLBACK" AND
           DEFINED YUKIIHOOK_ENABLE_SIG_GUARD AND NOT YUKIIHOOK_ENABLE_SIG_GUARD)
        list(APPEND YUKIIHOOK_COMPILE_DEFINITIONS "YUKIIHOOK_ENABLE_TRAP_FALLBACK=0")
    elseif(DEFINED ${_yh_opt})
        list(APPEND YUKIIHOOK_COMPILE_DEFINITIONS "${_yh_opt}=$<BOOL:${${_yh_opt}}>")
    else()
        list(APPEND YUKIIHOOK_COMPILE_DEFINITIONS "${_yh_opt}=1")
    endif()
endforeach()

if(DEFINED YUKIIHOOK_SYSTEM_PHDR_ITERATOR AND NOT "${YUKIIHOOK_SYSTEM_PHDR_ITERATOR}" STREQUAL "")
    list(APPEND YUKIIHOOK_COMPILE_DEFINITIONS
        "YUKIIHOOK_SYSTEM_PHDR_ITERATOR=${YUKIIHOOK_SYSTEM_PHDR_ITERATOR}")
endif()

set(YUKIIHOOK_EMBED_DEFINITIONS
    ${YUKIIHOOK_COMPILE_DEFINITIONS}
    "YUKIIHOOK_STATIC=1"
    "YUKIIHOOK_BUILDING=1")
