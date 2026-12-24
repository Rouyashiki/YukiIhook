# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rouyashiki <https://rouyashiki.org>

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)
find_package(Threads REQUIRED)

add_library(yukiihook ${YUKIIHOOK_LIBRARY_TYPE} ${YUKIIHOOK_SOURCES})
add_library(YukiIhook::yukiihook ALIAS yukiihook)

set_property(SOURCE ${YUKIIHOOK_ASM_ONLY_SOURCES} APPEND PROPERTY COMPILE_OPTIONS -fno-lto)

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

if(YUKIIHOOK_NO_UNWIND_SOURCES)
    set_property(SOURCE ${YUKIIHOOK_NO_UNWIND_SOURCES}
        TARGET_DIRECTORY yukiihook
        APPEND PROPERTY COMPILE_OPTIONS
            "$<$<NOT:$<CONFIG:Debug>>:-fno-unwind-tables>"
            "$<$<NOT:$<CONFIG:Debug>>:-fno-asynchronous-unwind-tables>")
endif()

if(YUKIIHOOK_LTO)
    if(YUKIIHOOK_LIBRARY_TYPE STREQUAL "STATIC" AND
       CMAKE_CXX_COMPILER_ID STREQUAL "Clang" AND CMAKE_CXX_COMPILER_AR)
        set(CMAKE_AR "${CMAKE_CXX_COMPILER_AR}")
        if(CMAKE_CXX_COMPILER_RANLIB)
            set(CMAKE_RANLIB "${CMAKE_CXX_COMPILER_RANLIB}")
        endif()
    endif()
    set(_yukiihook_lto_flag "-flto=full")
    if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
        set(_yukiihook_lto_flag "-flto")
    endif()
    string(TOUPPER "${CMAKE_BUILD_TYPE}" _yukiihook_cfg_upper)
    get_property(_yukiihook_is_multi_config GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
    if(_yukiihook_is_multi_config)
        target_compile_options(yukiihook PRIVATE
            "$<$<AND:$<OR:$<CONFIG:Release>,$<CONFIG:MinSizeRel>>,$<COMPILE_LANGUAGE:C,CXX>>:${_yukiihook_lto_flag}>")
        target_link_options(yukiihook PRIVATE
            "$<$<OR:$<CONFIG:Release>,$<CONFIG:MinSizeRel>>:${_yukiihook_lto_flag}>")
        if(YUKIIHOOK_LIBRARY_TYPE STREQUAL "STATIC")
            target_link_options(yukiihook INTERFACE
                "$<BUILD_INTERFACE:$<$<OR:$<CONFIG:Release>,$<CONFIG:MinSizeRel>>:${_yukiihook_lto_flag}>>")
            # Resolve the selected archive in the directory that imported it.
            # A parent linking an interface wrapper cannot see that local target
            # when evaluating INTERFACE_LINK_OPTIONS.
            target_link_libraries(yukiihook INTERFACE
                "$<INSTALL_INTERFACE:$<$<OR:$<STREQUAL:$<TARGET_FILE:YukiIhook::yukiihook>,$<TARGET_PROPERTY:YukiIhook::yukiihook,IMPORTED_LOCATION_RELEASE>>,$<STREQUAL:$<TARGET_FILE:YukiIhook::yukiihook>,$<TARGET_PROPERTY:YukiIhook::yukiihook,IMPORTED_LOCATION_MINSIZEREL>>>:${_yukiihook_lto_flag}>>")
            if(YUKIIHOOK_HAS_ICF_SAFE)
                target_link_options(yukiihook INTERFACE
                    "$<BUILD_INTERFACE:$<$<OR:$<CONFIG:Release>,$<CONFIG:MinSizeRel>>:-Wl,--icf=safe>>")
            endif()
        endif()
    else()
        if(_yukiihook_cfg_upper MATCHES "^(RELEASE|MINSIZEREL)$")
            target_compile_options(yukiihook PRIVATE
                "$<$<COMPILE_LANGUAGE:C,CXX>:${_yukiihook_lto_flag}>")
            target_link_options(yukiihook PRIVATE "${_yukiihook_lto_flag}")
            if(YUKIIHOOK_LIBRARY_TYPE STREQUAL "STATIC")
                target_link_options(yukiihook INTERFACE
                    "$<BUILD_INTERFACE:${_yukiihook_lto_flag}>")
                if(YUKIIHOOK_HAS_ICF_SAFE)
                    target_link_options(yukiihook INTERFACE
                        "$<BUILD_INTERFACE:-Wl,--icf=safe>")
                endif()
            endif()
        endif()
        if(YUKIIHOOK_LIBRARY_TYPE STREQUAL "STATIC")
            target_link_libraries(yukiihook INTERFACE
                "$<INSTALL_INTERFACE:$<$<OR:$<STREQUAL:$<TARGET_FILE:YukiIhook::yukiihook>,$<TARGET_PROPERTY:YukiIhook::yukiihook,IMPORTED_LOCATION_RELEASE>>,$<STREQUAL:$<TARGET_FILE:YukiIhook::yukiihook>,$<TARGET_PROPERTY:YukiIhook::yukiihook,IMPORTED_LOCATION_MINSIZEREL>>>:${_yukiihook_lto_flag}>>")
        endif()
    endif()
    unset(_yukiihook_is_multi_config)
    unset(_yukiihook_cfg_upper)
    unset(_yukiihook_lto_flag)
endif()

target_compile_definitions(yukiihook PRIVATE ${YUKIIHOOK_COMPILE_DEFINITIONS})
target_compile_options(yukiihook PRIVATE ${YUKIIHOOK_FCF_PROTECTION_FLAG})

if(YUKIIHOOK_TARGET_IS_ARM64 AND YUKIIHOOK_HAS_BRANCH_PROTECTION)
    target_compile_options(yukiihook PRIVATE -mbranch-protection=standard)
endif()

target_link_libraries(yukiihook PRIVATE Threads::Threads ${CMAKE_DL_LIBS})
include("${PROJECT_SOURCE_DIR}/cmake/YukiIhookCetRuntime.cmake")

if(YUKIIHOOK_LIBRARY_TYPE STREQUAL "STATIC")
    target_compile_definitions(yukiihook PUBLIC YUKIIHOOK_STATIC=1)
    target_link_options(yukiihook INTERFACE ${YUKIIHOOK_EMBED_LINK_OPTIONS})
else()
    set_property(TARGET yukiihook APPEND PROPERTY LINK_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/yukiihook.map")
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
    set(_yukiihook_raw_api "${CMAKE_SYSTEM_VERSION}")
    if(ANDROID_PLATFORM_LEVEL)
        set(_yukiihook_raw_api "${ANDROID_PLATFORM_LEVEL}")
    elseif(CMAKE_ANDROID_API)
        set(_yukiihook_raw_api "${CMAKE_ANDROID_API}")
    endif()
    string(REGEX REPLACE "^[Aa][Nn][Dd][Rr][Oo][Ii][Dd]-" "" _yukiihook_build_api "${_yukiihook_raw_api}")
    if(DEFINED "NDK_PLATFORM_ALIAS_${_yukiihook_build_api}")
        string(REGEX REPLACE "^[Aa][Nn][Dd][Rr][Oo][Ii][Dd]-" "" _yukiihook_build_api
            "${NDK_PLATFORM_ALIAS_${_yukiihook_build_api}}")
    endif()
    set(_yukiihook_ndk_dir "${CMAKE_ANDROID_NDK}")
    if(NOT _yukiihook_ndk_dir AND DEFINED ANDROID_NDK)
        set(_yukiihook_ndk_dir "${ANDROID_NDK}")
    endif()
    if(_yukiihook_ndk_dir AND EXISTS "${_yukiihook_ndk_dir}/meta/platforms.json")
        file(READ "${_yukiihook_ndk_dir}/meta/platforms.json" _yukiihook_platforms_json)
        string(JSON _yukiihook_alias_api ERROR_VARIABLE _yukiihook_alias_err
            GET "${_yukiihook_platforms_json}" "aliases" "${_yukiihook_build_api}")
        if(NOT _yukiihook_alias_err AND _yukiihook_alias_api MATCHES "^[0-9]+$")
            set(_yukiihook_build_api "${_yukiihook_alias_api}")
        endif()
        unset(_yukiihook_alias_api)
        unset(_yukiihook_alias_err)
        unset(_yukiihook_platforms_json)
    endif()
    unset(_yukiihook_ndk_dir)
    unset(_yukiihook_raw_api)
    file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/android-api.txt" "${_yukiihook_build_api}\n")
    install(FILES "${CMAKE_CURRENT_BINARY_DIR}/android-api.txt"
        DESTINATION "${_yukiihook_export_cmakedir}" COMPONENT production)
else()
    set(_yukiihook_install_libdir "${CMAKE_INSTALL_LIBDIR}")
    set(_yukiihook_install_cmakedir "${CMAKE_INSTALL_LIBDIR}/cmake/YukiIhook")
    set(_yukiihook_export_cmakedir "${_yukiihook_install_cmakedir}")
    set(_yukiihook_effective_ptr_width "${YUKIIHOOK_TARGET_POINTER_SIZE}")
    if(NOT _yukiihook_effective_ptr_width)
        set(_yukiihook_effective_ptr_width "${CMAKE_SIZEOF_VOID_P}")
    endif()
    # A Linux toolchain may omit the processor or keep the host name under -m32 or cross-compilers.
    function(_yukiihook_host_processor output)
        set(processor "${CMAKE_SYSTEM_PROCESSOR}")
        if(YUKIIHOOK_TARGET_IS_INTEL)
            if(_yukiihook_effective_ptr_width EQUAL 4)
                set(processor i386)
            else()
                set(processor x86_64)
            endif()
        elseif(YUKIIHOOK_TARGET_IS_ARM64)
            set(processor aarch64)
        elseif(YUKIIHOOK_TARGET_IS_ARM32)
            set(processor arm)
        elseif(NOT processor)
            foreach(_yh_triple IN ITEMS "${CMAKE_CXX_COMPILER_TARGET}"
                                        "${CMAKE_C_COMPILER_TARGET}"
                                        "${CMAKE_LIBRARY_ARCHITECTURE}"
                                        "${CMAKE_CXX_LIBRARY_ARCHITECTURE}"
                                        "${CMAKE_C_LIBRARY_ARCHITECTURE}")
                if(_yh_triple MATCHES "^([^-]+)-")
                    set(processor "${CMAKE_MATCH_1}")
                    break()
                endif()
            endforeach()
        endif()
        if(NOT processor MATCHES "^[a-zA-Z0-9][a-zA-Z0-9_.+-]*$")
            message(FATAL_ERROR "Set CMAKE_SYSTEM_PROCESSOR to the Linux target architecture")
        endif()
        set(${output} "${processor}" PARENT_SCOPE)
    endfunction()
    _yukiihook_host_processor(_yukiihook_install_processor)
    file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/host-arch.txt"
        "${_yukiihook_effective_ptr_width}\n${_yukiihook_install_processor}\n")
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
