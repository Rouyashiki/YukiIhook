# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rouyashiki <https://rouyashiki.org>

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)
find_package(Threads REQUIRED)

add_library(yukiihook ${YUKIIHOOK_LIBRARY_TYPE} ${YUKIIHOOK_SOURCES})
add_library(YukiIhook::yukiihook ALIAS yukiihook)

target_compile_features(yukiihook
    PRIVATE cxx_std_17
    INTERFACE $<BUILD_INTERFACE:cxx_std_17>)
set_target_properties(yukiihook PROPERTIES
    CXX_STANDARD 17
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    POSITION_INDEPENDENT_CODE ON
    CXX_VISIBILITY_PRESET hidden
    C_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON)

target_include_directories(yukiihook PUBLIC
    "$<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>"
    "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>"
    PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")

set(_yukiihook_gnu_opt "-${YUKIIHOOK_RELEASE_OPTIMIZATION}")
if(YUKIIHOOK_RELEASE_OPTIMIZATION STREQUAL "Oz")
    set(_yukiihook_gnu_opt "-Os")
endif()

target_compile_options(yukiihook PRIVATE
    ${YUKIIHOOK_COMPILE_OPTIONS}
    ${_yh_no_exceptions_options}
    -fno-rtti
    "$<$<COMPILE_LANGUAGE:CXX>:-fno-threadsafe-statics>"
    -funwind-tables
    "$<$<NOT:$<CONFIG:Debug>>:-ffunction-sections>"
    "$<$<NOT:$<CONFIG:Debug>>:-fdata-sections>"
    "$<$<AND:$<OR:$<CONFIG:Release>,$<CONFIG:MinSizeRel>>,$<COMPILE_LANG_AND_ID:CXX,Clang>>:-${YUKIIHOOK_RELEASE_OPTIMIZATION}>"
    "$<$<AND:$<OR:$<CONFIG:Release>,$<CONFIG:MinSizeRel>>,$<COMPILE_LANG_AND_ID:CXX,GNU>>:${_yukiihook_gnu_opt}>")

include(CheckLinkerFlag)
if(NOT DEFINED YUKIIHOOK_HAS_ICF_SAFE)
    check_linker_flag(CXX "-Wl,--icf=safe" YUKIIHOOK_HAS_ICF_SAFE)
endif()

# Internal leaf/management TUs never appear on intercepted user call stacks and do not propagate
# C++ exceptions; suppress DWARF/EHABI unwind tables on them in non-Debug builds (paired with
# -ffunction-sections) while preserving full CFI on dispatch, deflector, proxy, listener,
# slot-interceptor, symbol-monitor, self-unwinding backtracer/thread-table units, and public C-API
# entry units.
set(_yukiihook_no_unwind_sources
    "${PROJECT_SOURCE_DIR}/src/runtime/arena.cpp"
    "${PROJECT_SOURCE_DIR}/src/runtime/sig_guard.cpp"
    "${PROJECT_SOURCE_DIR}/src/runtime/sync.cpp"
    "${PROJECT_SOURCE_DIR}/src/runtime/quiesce.cpp"
    "${PROJECT_SOURCE_DIR}/src/runtime/patch_backend.cpp"
    "${PROJECT_SOURCE_DIR}/src/runtime/fork.cpp"
    "${PROJECT_SOURCE_DIR}/src/runtime/pool.cpp"
    "${PROJECT_SOURCE_DIR}/src/runtime/trap_dispatch.cpp"
    "${PROJECT_SOURCE_DIR}/src/runtime/recorder.cpp"
    "${PROJECT_SOURCE_DIR}/src/elf/bounds.cpp"
    "${PROJECT_SOURCE_DIR}/src/elf/xz_minidec.cpp"
    "${PROJECT_SOURCE_DIR}/src/elf/sym_cache.cpp"
    "${PROJECT_SOURCE_DIR}/src/elf/elf_sym.cpp"
    "${PROJECT_SOURCE_DIR}/src/elf/insn_decode.cpp"
    "${PROJECT_SOURCE_DIR}/src/elf/pattern_scan.cpp"
    "${PROJECT_SOURCE_DIR}/src/arch/arm64_reloc.cpp"
    "${PROJECT_SOURCE_DIR}/src/arch/arm32_reloc.cpp"
    "${PROJECT_SOURCE_DIR}/src/engine/hook_install.cpp"
    "${PROJECT_SOURCE_DIR}/src/engine/hook_lifecycle.cpp"
    "${PROJECT_SOURCE_DIR}/src/engine/chain_hook.cpp")
if(NOT YUKIIHOOK_ENABLE_DWARF_SHADOW_UNWIND AND NOT YUKIIHOOK_ENABLE_BACKTRACER)
    list(APPEND _yukiihook_no_unwind_sources "${PROJECT_SOURCE_DIR}/src/engine/thread_table.cpp")
endif()
set_property(SOURCE ${_yukiihook_no_unwind_sources} APPEND PROPERTY COMPILE_OPTIONS
    "$<$<NOT:$<CONFIG:Debug>>:-fno-unwind-tables>"
    "$<$<NOT:$<CONFIG:Debug>>:-fno-asynchronous-unwind-tables>")

if(YUKIIHOOK_LTO)
    set(_yukiihook_lto_flag "-flto=full")
    if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
        set(_yukiihook_lto_flag "-flto")
    endif()
    string(TOUPPER "${CMAKE_BUILD_TYPE}" _yukiihook_cfg_upper)
    if(CMAKE_CONFIGURATION_TYPES)
        target_compile_options(yukiihook PRIVATE
            "$<$<AND:$<OR:$<CONFIG:Release>,$<CONFIG:MinSizeRel>>,$<COMPILE_LANGUAGE:C,CXX>>:${_yukiihook_lto_flag}>")
        target_link_options(yukiihook PRIVATE
            "$<$<OR:$<CONFIG:Release>,$<CONFIG:MinSizeRel>>:${_yukiihook_lto_flag}>")
        if(YUKIIHOOK_LIBRARY_TYPE STREQUAL "STATIC")
            target_link_options(yukiihook INTERFACE
                "$<$<OR:$<CONFIG:Release>,$<CONFIG:MinSizeRel>>:${_yukiihook_lto_flag}>")
            if(YUKIIHOOK_HAS_ICF_SAFE)
                target_link_options(yukiihook INTERFACE
                    "$<BUILD_INTERFACE:$<$<OR:$<CONFIG:Release>,$<CONFIG:MinSizeRel>>:-Wl,--icf=safe>>")
            endif()
        endif()
    elseif(_yukiihook_cfg_upper MATCHES "^(RELEASE|MINSIZEREL)$")
        target_compile_options(yukiihook PRIVATE
            "$<$<COMPILE_LANGUAGE:C,CXX>:${_yukiihook_lto_flag}>")
        target_link_options(yukiihook PRIVATE "${_yukiihook_lto_flag}")
        if(YUKIIHOOK_LIBRARY_TYPE STREQUAL "STATIC")
            target_link_options(yukiihook INTERFACE
                "$<BUILD_INTERFACE:${_yukiihook_lto_flag}>"
                "$<INSTALL_INTERFACE:${_yukiihook_lto_flag}>")
            if(YUKIIHOOK_HAS_ICF_SAFE)
                target_link_options(yukiihook INTERFACE
                    "$<BUILD_INTERFACE:-Wl,--icf=safe>")
            endif()
        endif()
    endif()
    unset(_yukiihook_cfg_upper)
    unset(_yukiihook_lto_flag)
endif()

target_compile_definitions(yukiihook PRIVATE ${YUKIIHOOK_COMPILE_DEFINITIONS})

if(YUKIIHOOK_TARGET_IS_ARM64 AND YUKIIHOOK_HAS_BRANCH_PROTECTION)
    target_compile_options(yukiihook PRIVATE -mbranch-protection=standard)
endif()

target_link_libraries(yukiihook PRIVATE Threads::Threads ${CMAKE_DL_LIBS})

if(YUKIIHOOK_LIBRARY_TYPE STREQUAL "STATIC")
    target_compile_definitions(yukiihook PUBLIC YUKIIHOOK_STATIC=1)
else()
    set_target_properties(yukiihook PROPERTIES LINK_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/yukiihook.map")
    target_link_options(yukiihook PRIVATE
        -Wl,-z,max-page-size=16384
        -Wl,-z,nodelete
        "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/yukiihook.map"
        -Wl,--exclude-libs,ALL
        -Wl,-Bsymbolic-functions
        "$<$<NOT:$<CONFIG:Debug>>:-Wl,--gc-sections>"
        "$<$<AND:$<OR:$<CONFIG:Release>,$<CONFIG:MinSizeRel>>,$<BOOL:${YUKIIHOOK_HAS_ICF_SAFE}>>:-Wl,--icf=safe>")
endif()

if(ANDROID)
    set(_yukiihook_install_abi "${CMAKE_ANDROID_ARCH_ABI}")
    if(NOT _yukiihook_install_abi)
        set(_yukiihook_install_abi "${ANDROID_ABI}")
    endif()
    if(NOT _yukiihook_install_abi)
        message(FATAL_ERROR "YukiIhook Android install requires CMAKE_ANDROID_ARCH_ABI or ANDROID_ABI")
    endif()
    set(_yukiihook_install_libdir "${CMAKE_INSTALL_LIBDIR}/${_yukiihook_install_abi}")
    set(_yukiihook_install_cmakedir "${CMAKE_INSTALL_LIBDIR}/cmake/YukiIhook")
    set(_yukiihook_export_cmakedir "${_yukiihook_install_cmakedir}/${_yukiihook_install_abi}")
    set(_yukiihook_build_api "${CMAKE_SYSTEM_VERSION}")
    if(ANDROID_PLATFORM_LEVEL)
        set(_yukiihook_build_api "${ANDROID_PLATFORM_LEVEL}")
    elseif(CMAKE_ANDROID_API)
        set(_yukiihook_build_api "${CMAKE_ANDROID_API}")
    endif()
    file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/android-api.txt" "${_yukiihook_build_api}\n")
    install(FILES "${CMAKE_CURRENT_BINARY_DIR}/android-api.txt"
        DESTINATION "${_yukiihook_export_cmakedir}" COMPONENT production)
else()
    set(_yukiihook_install_libdir "${CMAKE_INSTALL_LIBDIR}")
    set(_yukiihook_install_cmakedir "${CMAKE_INSTALL_LIBDIR}/cmake/YukiIhook")
    set(_yukiihook_export_cmakedir "${_yukiihook_install_cmakedir}")
    file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/host-arch.txt"
        "${CMAKE_SIZEOF_VOID_P}\n${CMAKE_SYSTEM_PROCESSOR}\n")
    install(FILES "${CMAKE_CURRENT_BINARY_DIR}/host-arch.txt"
        DESTINATION "${_yukiihook_install_cmakedir}" COMPONENT production)
endif()

install(TARGETS yukiihook EXPORT YukiIhookTargets
    ARCHIVE DESTINATION "${_yukiihook_install_libdir}" COMPONENT production
    LIBRARY DESTINATION "${_yukiihook_install_libdir}" COMPONENT production)
install(EXPORT YukiIhookTargets NAMESPACE YukiIhook::
    DESTINATION "${_yukiihook_export_cmakedir}" COMPONENT production)
configure_package_config_file("${PROJECT_SOURCE_DIR}/cmake/YukiIhookConfig.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/YukiIhookConfig.cmake"
    INSTALL_DESTINATION "${_yukiihook_install_cmakedir}")
set(_yukiihook_version_compat SameMajorVersion)
if(PROJECT_VERSION_MAJOR EQUAL 0)
    set(_yukiihook_version_compat SameMinorVersion)
endif()
write_basic_package_version_file("${CMAKE_CURRENT_BINARY_DIR}/YukiIhookBasicVersion.cmake"
    VERSION ${PROJECT_VERSION} COMPATIBILITY ${_yukiihook_version_compat} ARCH_INDEPENDENT)
file(READ "${CMAKE_CURRENT_BINARY_DIR}/YukiIhookBasicVersion.cmake" YUKIIHOOK_VERSION_FILE)
string(FIND "${YUKIIHOOK_VERSION_FILE}" "# if the installed or the using project don't have"
       _yukiihook_arch_check)
if(_yukiihook_arch_check GREATER -1)
    string(SUBSTRING "${YUKIIHOOK_VERSION_FILE}" 0 ${_yukiihook_arch_check} YUKIIHOOK_VERSION_FILE)
endif()
configure_file("${PROJECT_SOURCE_DIR}/cmake/YukiIhookConfigVersion.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/YukiIhookConfigVersion.cmake" @ONLY)
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/YukiIhookConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/YukiIhookConfigVersion.cmake"
    DESTINATION "${_yukiihook_install_cmakedir}" COMPONENT production)
install(FILES "${PROJECT_SOURCE_DIR}/include/yukiihook.h"
    "${PROJECT_SOURCE_DIR}/include/yukiihook.hpp"
    DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}" COMPONENT production)
install(FILES "${PROJECT_SOURCE_DIR}/LICENSE"
    DESTINATION "${CMAKE_INSTALL_DATADIR}/licenses/YukiIhook" COMPONENT production)
install(DIRECTORY "${PROJECT_SOURCE_DIR}/docs/"
    DESTINATION "${CMAKE_INSTALL_DATADIR}/doc/YukiIhook" COMPONENT production FILES_MATCHING PATTERN "*.md")
