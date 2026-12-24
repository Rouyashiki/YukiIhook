# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rouyashiki <https://rouyashiki.org>

cmake_minimum_required(VERSION 3.22)
set(YH_LANG CXX CACHE STRING "C or CXX")
set(YH_FORM package CACHE STRING "package or sources")
set(YH_LIB_TYPE SHARED CACHE STRING "Expected package library type (SHARED or STATIC)")
option(YH_WRAP_PACKAGE "Import the package in a subdirectory and link through an interface library" OFF)
set(YUKIIHOOK_PROFILE FULL CACHE STRING "Expected SDK profile")
if(NOT YH_LANG MATCHES "^(C|CXX)$" OR NOT YH_FORM MATCHES "^(package|sources)$" OR
   NOT YH_LIB_TYPE MATCHES "^(SHARED|STATIC)$" OR NOT YUKIIHOOK_PROFILE MATCHES "^(FULL|CORE|LITE)$")
    message(FATAL_ERROR "Invalid SDK consumer configuration")
endif()

# A C consumer of the shared package must work without enabling C++.
if(YH_LANG STREQUAL "C" AND YH_FORM STREQUAL "package" AND YH_LIB_TYPE STREQUAL "SHARED")
    project(YukiIhookConsumer LANGUAGES C)
else()
    project(YukiIhookConsumer LANGUAGES C CXX)
endif()

set(YH_DIR_COMPILE_OPTIONS "" CACHE STRING "Optional directory compile options before find_package")
set(YH_DIR_LINK_OPTIONS "" CACHE STRING "Optional directory link options before find_package")
if(YH_DIR_COMPILE_OPTIONS)
    add_compile_options(${YH_DIR_COMPILE_OPTIONS})
endif()
if(YH_DIR_LINK_OPTIONS)
    add_link_options(${YH_DIR_LINK_OPTIONS})
endif()

set(_yh_restore_try_compile_cfg FALSE)
if(CMAKE_BUILD_TYPE AND NOT DEFINED CMAKE_TRY_COMPILE_CONFIGURATION)
    set(CMAKE_TRY_COMPILE_CONFIGURATION "${CMAKE_BUILD_TYPE}")
    set(_yh_restore_try_compile_cfg TRUE)
endif()
find_package(Threads REQUIRED)
if(_yh_restore_try_compile_cfg)
    unset(CMAKE_TRY_COMPILE_CONFIGURATION)
endif()
unset(_yh_restore_try_compile_cfg)
if(YH_LANG STREQUAL "C")
    add_library(core SHARED probe.c ../../c_abi_layout.c)
else()
    add_library(core SHARED probe.cpp)
endif()
target_compile_options(core PRIVATE -Wall -Wextra -Wpedantic -Werror)
target_link_options(core PRIVATE "LINKER:-z,defs")
# Check each requested feature independently of the SDK's runtime report.
foreach(feature IN ITEMS BACKTRACER PATTERN_SCAN)
    set(_expect_${feature} OFF)
    if(YUKIIHOOK_ENABLE_${feature} OR
       (NOT DEFINED YUKIIHOOK_ENABLE_${feature} AND YUKIIHOOK_PROFILE STREQUAL "FULL"))
        set(_expect_${feature} ON)
    endif()
    target_compile_definitions(core PRIVATE "YH_EXPECT_${feature}=$<BOOL:${_expect_${feature}}>")
endforeach()

if(YH_FORM STREQUAL "package")
    if(YH_WRAP_PACKAGE)
        add_subdirectory(wrapper)
        set(_sdk_target wrapped_sdk)
    else()
        find_package(YukiIhook CONFIG REQUIRED)
        get_target_property(_sdk_type YukiIhook::yukiihook TYPE)
        set(_sdk_target YukiIhook::yukiihook)
    endif()
    if(NOT _sdk_type STREQUAL "${YH_LIB_TYPE}_LIBRARY")
        message(FATAL_ERROR "Expected ${YH_LIB_TYPE} SDK, found ${_sdk_type}")
    endif()
else()
    set(YH_LIB_TYPE STATIC)
    include("${CMAKE_CURRENT_LIST_DIR}/../../../cmake/YukiIhookSources.cmake")
endif()

set(_consumers core)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND YH_LIB_TYPE STREQUAL "STATIC" AND _expect_BACKTRACER)
    add_executable(static_backtrace EXCLUDE_FROM_ALL static_backtrace.c)
    set_target_properties(static_backtrace PROPERTIES
        LINKER_LANGUAGE CXX CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN ON)
    target_compile_options(static_backtrace PRIVATE
        "$<$<COMPILE_LANGUAGE:C>:-Wall;-Wextra;-Wpedantic;-Werror;-O2;-fomit-frame-pointer;-fno-optimize-sibling-calls;-fasynchronous-unwind-tables>")
    target_link_options(static_backtrace PRIVATE -static)
    list(APPEND _consumers static_backtrace)

    if(NOT CMAKE_TRY_COMPILE_TARGET_TYPE STREQUAL "STATIC_LIBRARY")
        include(CheckLinkerFlag)
        include(CMakePushCheckState)
        cmake_push_check_state(RESET)
        set(CMAKE_REQUIRED_FLAGS "-fPIE")
        check_linker_flag(CXX "-static-pie" YH_HAS_STATIC_PIE)
        cmake_pop_check_state()
    endif()
    if(YH_HAS_STATIC_PIE)
        add_executable(static_pie_unwind EXCLUDE_FROM_ALL static_backtrace.c)
        set_target_properties(static_pie_unwind PROPERTIES
            LINKER_LANGUAGE CXX CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN ON
            POSITION_INDEPENDENT_CODE ON)
        target_compile_options(static_pie_unwind PRIVATE
            "$<$<COMPILE_LANGUAGE:C>:-Wall;-Wextra;-Wpedantic;-Werror;-O2;-fPIE;-fomit-frame-pointer;-fno-optimize-sibling-calls;-fasynchronous-unwind-tables>")
        target_link_options(static_pie_unwind PRIVATE -static-pie)
        list(APPEND _consumers static_pie_unwind)
    endif()
endif()

foreach(_target IN LISTS _consumers)
    set_target_properties(${_target} PROPERTIES
        C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF
        CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON CXX_EXTENSIONS OFF)
    if(YH_FORM STREQUAL "package")
        target_link_libraries(${_target} PRIVATE ${_sdk_target})
    else()
        target_sources(${_target} PRIVATE ${YUKIIHOOK_SOURCES})
        target_include_directories(${_target} PRIVATE ${YUKIIHOOK_INCLUDE_DIRS})
        target_compile_definitions(${_target} PRIVATE ${YUKIIHOOK_EMBED_DEFINITIONS})
        target_compile_options(${_target} PRIVATE ${YUKIIHOOK_EMBED_COMPILE_OPTIONS})
        target_link_options(${_target} PRIVATE ${YUKIIHOOK_EMBED_LINK_OPTIONS})
    endif()
    target_link_libraries(${_target} PRIVATE Threads::Threads ${CMAKE_DL_LIBS})
endforeach()

if(ANDROID)
    add_custom_command(TARGET core POST_BUILD
        COMMAND "${CMAKE_COMMAND}" "-DREADELF=${CMAKE_READELF}" "-DABI=${CMAKE_ANDROID_ARCH_ABI}"
                "-DLIB_TYPE=${YH_LIB_TYPE}" "-DFILE=$<TARGET_FILE:core>"
                -P "${CMAKE_CURRENT_SOURCE_DIR}/android_elf.cmake"
        VERBATIM)
endif()

add_executable(consumer main.c)
target_link_libraries(consumer PRIVATE core)
