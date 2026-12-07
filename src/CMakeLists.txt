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
    -fno-exceptions
    -fno-rtti
    "$<$<COMPILE_LANGUAGE:CXX>:-fno-threadsafe-statics>"
    -funwind-tables
    "$<$<CONFIG:Release>:-ffunction-sections>"
    "$<$<CONFIG:Release>:-fdata-sections>"
    "$<$<AND:$<CONFIG:Release>,$<COMPILE_LANG_AND_ID:CXX,Clang>>:-${YUKIIHOOK_RELEASE_OPTIMIZATION}>"
    "$<$<AND:$<CONFIG:Release>,$<COMPILE_LANG_AND_ID:CXX,GNU>>:${_yukiihook_gnu_opt}>")

target_compile_definitions(yukiihook PRIVATE ${YUKIIHOOK_COMPILE_DEFINITIONS})

if(YUKIIHOOK_TARGET_IS_ARM64 AND YUKIIHOOK_HAS_BRANCH_PROTECTION)
    target_compile_options(yukiihook PRIVATE -mbranch-protection=standard)
endif()

target_link_libraries(yukiihook PRIVATE Threads::Threads ${CMAKE_DL_LIBS})

if(YUKIIHOOK_LIBRARY_TYPE STREQUAL "STATIC")
    target_compile_definitions(yukiihook PUBLIC YUKIIHOOK_STATIC=1)
else()
    include(CheckLinkerFlag)
    if(NOT DEFINED YUKIIHOOK_HAS_ICF_SAFE)
        check_linker_flag(CXX "-Wl,--icf=safe" YUKIIHOOK_HAS_ICF_SAFE)
    endif()
    set_target_properties(yukiihook PROPERTIES LINK_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/yukiihook.map")
    target_link_options(yukiihook PRIVATE
        -Wl,-z,max-page-size=16384
        -Wl,-z,nodelete
        "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/yukiihook.map"
        -Wl,--exclude-libs,ALL
        -Wl,-Bsymbolic-functions
        "$<$<CONFIG:Release>:-Wl,--gc-sections>"
        "$<$<AND:$<CONFIG:Release>,$<BOOL:${YUKIIHOOK_HAS_ICF_SAFE}>>:-Wl,--icf=safe>")
endif()
