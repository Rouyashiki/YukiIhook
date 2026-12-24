# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rouyashiki <https://rouyashiki.org>

cmake_minimum_required(VERSION 3.22)
project(YukiIhookTests LANGUAGES C CXX ASM)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
enable_testing()

set(YUKIIHOOK_ROOT "${CMAKE_CURRENT_LIST_DIR}/..")
option(YUKIIHOOK_ARCH_TESTS_ONLY "Build the offline architecture tests without the native runtime" OFF)
if(NOT YUKIIHOOK_ARCH_TESTS_ONLY)
    find_package(Threads REQUIRED)
    add_subdirectory("${YUKIIHOOK_ROOT}" sdk)
endif()
include("${YUKIIHOOK_ROOT}/cmake/YukiIhookSources.cmake")
add_compile_options(${YUKIIHOOK_FCF_PROTECTION_FLAG})

set(_yh_is_arm64 "${YUKIIHOOK_TARGET_IS_ARM64}")
set(_yh_has_bti "${YUKIIHOOK_HAS_BRANCH_PROTECTION}")
set(_yh_test_cxx_flags -Wall -Wextra -Wpedantic -Werror -UNDEBUG -funwind-tables
    "$<$<CXX_COMPILER_ID:GNU>:-fno-ipa-ra;-fno-ipa-cp-clone>")

add_library(yukiihook_test_arch STATIC ${YUKIIHOOK_ARCH_SOURCES})
set_target_properties(yukiihook_test_arch PROPERTIES
    CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON CXX_EXTENSIONS OFF POSITION_INDEPENDENT_CODE ON)
target_include_directories(yukiihook_test_arch PUBLIC ${YUKIIHOOK_INCLUDE_DIRS})
target_compile_definitions(yukiihook_test_arch PRIVATE ${YUKIIHOOK_COMPILE_DEFINITIONS})
target_compile_options(yukiihook_test_arch
    PUBLIC "$<$<COMPILE_LANGUAGE:CXX>:-fvisibility=hidden>"
    PRIVATE ${_yh_test_cxx_flags} -fno-exceptions -fno-rtti -fno-threadsafe-statics)
if(_yh_is_arm64 AND _yh_has_bti)
    target_compile_options(yukiihook_test_arch PUBLIC -mbranch-protection=standard)
endif()

foreach(target IN ITEMS arch_tests reloc_fuzz)
    add_executable(${target} ${target}.cpp)
    set_target_properties(${target} PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON CXX_EXTENSIONS OFF)
    target_link_libraries(${target} PRIVATE yukiihook_test_arch)
    target_compile_options(${target} PRIVATE ${_yh_test_cxx_flags})
endforeach()
add_test(NAME arch_tests COMMAND arch_tests)
option(YUKIIHOOK_ENABLE_LIBFUZZER "Build reloc_fuzz with libFuzzer instrumentation" OFF)
if(YUKIIHOOK_ENABLE_LIBFUZZER)
    # Instrument the decoders as well as the input generator.
    target_sources(reloc_fuzz PRIVATE ${YUKIIHOOK_ARCH_SOURCES})
    target_compile_definitions(reloc_fuzz PRIVATE YUKIIHOOK_FUZZ_LIBFUZZER=1)
    target_compile_options(reloc_fuzz PRIVATE -fsanitize=fuzzer)
    target_link_options(reloc_fuzz PRIVATE -fsanitize=fuzzer)
    add_test(NAME reloc_fuzz COMMAND reloc_fuzz -runs=2000)
else()
    add_test(NAME reloc_fuzz COMMAND reloc_fuzz --iterations 2000)
endif()
if(YUKIIHOOK_ARCH_TESTS_ONLY)
    return()
endif()

set(_yh_ptr_width "${YUKIIHOOK_TARGET_POINTER_SIZE}")
if(NOT _yh_ptr_width)
    set(_yh_ptr_width "${CMAKE_SIZEOF_VOID_P}")
endif()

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
target_compile_definitions(yukiihook_dlopen_target PRIVATE "$<$<PLATFORM_ID:Linux,Android>:_GNU_SOURCE>")
target_link_libraries(yukiihook_dlopen_target PRIVATE ${CMAKE_DL_LIBS})
target_link_options(yukiihook_dlopen_target PRIVATE -Wl,-Bsymbolic)
target_link_options(yukiihook_dlopen_target PRIVATE
    "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/test_dlopen_versions.map")
set_property(TARGET yukiihook_dlopen_target APPEND PROPERTY LINK_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/test_dlopen_versions.map")
if(_yh_is_arm64 AND ANDROID_SANITIZE MATCHES "memtag")
    target_compile_options(yukiihook_dlopen_target PRIVATE -fsanitize=memtag-globals)
    target_link_options(yukiihook_dlopen_target PRIVATE -fsanitize=memtag-globals)
endif()

# Single static internal library for white-box unit and fuzz targets.
foreach(unit IN LISTS YUKIIHOOK_SOURCES)
    get_source_file_property(options "${unit}" COMPILE_OPTIONS)
    if(NOT "-fno-exceptions" IN_LIST options OR NOT options MATCHES "no_exceptions[.]hpp")
        message(FATAL_ERROR "Missing source-level exception policy for ${unit}")
    endif()
endforeach()
if(YUKIIHOOK_ENABLE_DEBUGDATA_XZ AND (YUKIIHOOK_ENABLE_SYMBOL_RESOLVER OR YUKIIHOOK_ENABLE_SYMBOL_HOOK))
    add_executable(xz_allocation xz_allocation.cpp)
    target_include_directories(xz_allocation PRIVATE "${YUKIIHOOK_ROOT}/src")
    target_compile_features(xz_allocation PRIVATE cxx_std_17)
    target_compile_options(xz_allocation PRIVATE ${_yh_test_cxx_flags} -fno-exceptions -fno-rtti)
    add_test(NAME xz_allocation COMMAND xz_allocation)
endif()

if(NOT CMAKE_CROSSCOMPILING AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        set(_yh_visitor_abi_flags)
        if(YUKIIHOOK_TARGET_IS_INTEL)
            if(_yh_ptr_width EQUAL 4)
                list(APPEND _yh_visitor_abi_flags -m32)
            else()
                list(APPEND _yh_visitor_abi_flags -m64)
            endif()
        endif()
        if(CMAKE_CXX_COMPILER_TARGET AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
            list(APPEND _yh_visitor_abi_flags "--target=${CMAKE_CXX_COMPILER_TARGET}")
        elseif(CMAKE_CXX_FLAGS MATCHES "(^| )(--target=[^ ]+)")
            list(APPEND _yh_visitor_abi_flags "${CMAKE_MATCH_2}")
        endif()
        if(CMAKE_CXX_FLAGS MATCHES "(^| )-D_FILE_OFFSET_BITS=64( |$)")
            list(APPEND _yh_visitor_abi_flags -D_FILE_OFFSET_BITS=64)
        endif()
        if(CMAKE_CXX_FLAGS MATCHES "(^| )-D_TIME_BITS=64( |$)")
            list(APPEND _yh_visitor_abi_flags -D_TIME_BITS=64)
        endif()
        foreach(_api IN ITEMS image symbol)
            foreach(_mode IN ITEMS noexcept throwing conversion)
                foreach(_eh IN ITEMS -fno-exceptions -fexceptions)
                    set(_case "${_api}_visitor_${_mode}")
                    if(_eh STREQUAL "-fexceptions")
                        string(APPEND _case "_host_eh")
                    endif()
                    add_test(NAME ${_case} COMMAND "${CMAKE_CXX_COMPILER}"
                        ${_yh_visitor_abi_flags} -std=c++17 ${_eh} -fno-rtti -fsyntax-only
                        -DYUKIIHOOK_STATIC=1
                        "-I${YUKIIHOOK_ROOT}/include"
                        "-DYH_TEST_BY_NAME=$<STREQUAL:${_api},symbol>"
                        "-DYH_TEST_THROWING=$<STREQUAL:${_mode},throwing>"
                        "-DYH_TEST_CONVERSION=$<STREQUAL:${_mode},conversion>"
                        "${CMAKE_CURRENT_SOURCE_DIR}/image_visitor.cpp")
                    if(NOT _mode STREQUAL "noexcept")
                        set_tests_properties(${_case} PROPERTIES
                            PASS_REGULAR_EXPRESSION "symbol visitor must be noexcept")
                    endif()
                endforeach()
            endforeach()
        endforeach()
        unset(_yh_visitor_abi_flags)
    endif()

    set(_yh_elf_files OFF)
    if(YUKIIHOOK_ENABLE_SYMBOL_RESOLVER OR YUKIIHOOK_ENABLE_SYMBOL_HOOK)
        find_package(Python3 COMPONENTS Interpreter QUIET)
        set(_yh_elf_files ${Python3_Interpreter_FOUND})
    endif()
    # Keep fault counters local to each executable. The in-memory fixture needs no file reader.
    function(yukiihook_add_elf_test name)
        add_executable(${name} ${name}.cpp ${ARGN} "${YUKIIHOOK_ROOT}/src/runtime/sig_guard.cpp")
        target_compile_features(${name} PRIVATE cxx_std_17)
        target_include_directories(${name} PRIVATE "${YUKIIHOOK_ROOT}/src" "${YUKIIHOOK_ROOT}/include")
        set(defs ${YUKIIHOOK_COMPILE_DEFINITIONS})
        list(FILTER defs EXCLUDE REGEX "^YUKIIHOOK_ENABLE_SIG_GUARD=")
        target_compile_definitions(${name} PRIVATE ${defs} YUKIIHOOK_STATIC=1 YUKIIHOOK_ENABLE_SIG_GUARD=0
            YUKIIHOOK_TEST_ELF_FILES=$<BOOL:${_yh_elf_files}>)
        target_compile_options(${name} PRIVATE ${_yh_test_cxx_flags} -fno-exceptions -fno-rtti
            -include "${CMAKE_CURRENT_SOURCE_DIR}/elf_cache_faults.hpp")
        target_link_libraries(${name} PRIVATE Threads::Threads)
        if(_yh_elf_files)
            target_sources(${name} PRIVATE
                "${YUKIIHOOK_ROOT}/src/elf/sym_cache.cpp"
                "${YUKIIHOOK_ROOT}/src/elf/xz_minidec.cpp"
                "${YUKIIHOOK_ROOT}/src/runtime/arena.cpp")
            add_test(NAME ${name} COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/elf_cache.py"
                $<TARGET_FILE:${name}> "${_yh_ptr_width}" $<BOOL:${YUKIIHOOK_ENABLE_DEBUGDATA_XZ}>)
        else()
            add_test(NAME ${name} COMMAND ${name})
        endif()
    endfunction()
    if(_yh_elf_files)
        yukiihook_add_elf_test(elf_cache)
    endif()
    yukiihook_add_elf_test(elf_enumeration "${YUKIIHOOK_ROOT}/src/elf/bounds.cpp")
    target_compile_options(elf_enumeration PRIVATE -ffunction-sections -fdata-sections)
    target_link_options(elf_enumeration PRIVATE -Wl,--gc-sections)
endif()

set(_yh_internal_sources ${YUKIIHOOK_SOURCES})
list(REMOVE_ITEM _yh_internal_sources ${YUKIIHOOK_ARCH_SOURCES})
add_library(yukiihook_internal STATIC EXCLUDE_FROM_ALL ${_yh_internal_sources})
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
target_compile_options(yukiihook_internal
    PUBLIC "$<$<COMPILE_LANGUAGE:CXX>:-fvisibility=hidden>"
    PRIVATE -Wall -Wextra -Wpedantic -Werror -fno-exceptions -fno-rtti -fno-threadsafe-statics -funwind-tables
    "$<$<CXX_COMPILER_ID:GNU>:-fno-ipa-ra;-fno-ipa-cp-clone>")
if(_yh_is_arm64 AND _yh_has_bti)
    target_compile_options(yukiihook_internal PUBLIC -mbranch-protection=standard)
endif()
target_link_libraries(yukiihook_internal PUBLIC yukiihook_test_arch Threads::Threads ${CMAKE_DL_LIBS})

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

# Pure C11 ABI and core API lifecycle suite.
add_executable(c_host c_host.c c_abi_layout.c)
set_target_properties(c_host PROPERTIES
    LINKER_LANGUAGE CXX
    C_STANDARD 11
    C_STANDARD_REQUIRED ON
    C_EXTENSIONS OFF)
target_link_libraries(c_host PRIVATE YukiIhook::yukiihook Threads::Threads ${CMAKE_DL_LIBS})
target_compile_options(c_host PRIVATE -Wall -Wextra -Wpedantic -Werror -UNDEBUG
    "$<$<C_COMPILER_ID:GNU>:-fno-ipa-ra>")
add_test(NAME c_host COMMAND c_host)

# Internal runtime, ELF, signal-guard, quiesce, pool, backtracer, and fork-safety suite.
add_executable(runtime_tests runtime_tests.cpp)
set_target_properties(runtime_tests PROPERTIES
    CXX_STANDARD 17
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF)
target_link_libraries(runtime_tests PRIVATE yukiihook_internal yukiihook_test_target)
target_compile_options(runtime_tests PRIVATE ${_yh_test_cxx_flags} -fexceptions)
add_test(NAME runtime_tests COMMAND runtime_tests)
if(YUKIIHOOK_TARGET_IS_INTEL AND YUKIIHOOK_ENABLE_BACKTRACER)
    add_test(NAME intel_backtrace COMMAND runtime_tests --intel-backtrace)
    add_test(NAME intel_concurrent_backtrace COMMAND runtime_tests --intel-concurrent-backtrace)
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND YUKIIHOOK_TARGET_IS_INTEL)
    add_executable(intel_dependency_identity intel_dependency_identity.cpp)
    set_target_properties(intel_dependency_identity PROPERTIES
        CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON CXX_EXTENSIONS OFF)
    target_compile_options(intel_dependency_identity PRIVATE ${_yh_test_cxx_flags})
    target_link_libraries(intel_dependency_identity PRIVATE yukiihook_internal)
    function(yukiihook_add_dependency_identity_fixture suffix soname)
        foreach(role IN ITEMS real interposing root)
            set(target yukiihook_dependency_${role}${suffix})
            add_library(${target} SHARED test_duplicate_dependency.c)
            set_target_properties(${target} PROPERTIES
                C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
            target_compile_options(${target} PRIVATE
                -Wall -Wextra -Wpedantic -Werror -fsemantic-interposition)
            if(NOT role STREQUAL "root")
                set_target_properties(${target} PROPERTIES
                    OUTPUT_NAME yukiihook_dependency_duplicate
                    LIBRARY_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/dependency_${role}${suffix}")
                if(NOT soname STREQUAL "")
                    # The loader accepts long SONAMEs when the matching object
                    # was already opened by its short filesystem path.
                    set_target_properties(${target} PROPERTIES NO_SONAME TRUE)
                    target_link_options(${target} PRIVATE "-Wl,-soname,${soname}")
                endif()
            endif()
        endforeach()
        target_compile_definitions(yukiihook_dependency_real${suffix} PRIVATE YH_DEPENDENCY_VALUE=10)
        target_compile_definitions(yukiihook_dependency_interposing${suffix} PRIVATE YH_DEPENDENCY_VALUE=20)
        target_compile_definitions(yukiihook_dependency_root${suffix} PRIVATE
            YH_DEPENDENCY_VALUE=30 YH_DEPENDENCY_ROOT=1)
        target_link_options(yukiihook_dependency_root${suffix} PRIVATE -Wl,--no-as-needed)
        target_link_libraries(yukiihook_dependency_root${suffix} PRIVATE yukiihook_dependency_real${suffix})
        add_dependencies(intel_dependency_identity
            yukiihook_dependency_root${suffix} yukiihook_dependency_interposing${suffix})
        add_test(NAME intel_dependency_identity${suffix} COMMAND intel_dependency_identity
            $<TARGET_FILE:yukiihook_dependency_real${suffix}>
            $<TARGET_FILE:yukiihook_dependency_interposing${suffix}>
            $<TARGET_FILE:yukiihook_dependency_root${suffix}> ${ARGN})
    endfunction()
    yukiihook_add_dependency_identity_fixture("" "")
    string(REPEAT x 1023 _yh_max_dep_name)
    string(REPEAT x 1024 _yh_overlong_dep_name)
    yukiihook_add_dependency_identity_fixture(_max_name "${_yh_max_dep_name}")
    yukiihook_add_dependency_identity_fixture(_overlong_name "${_yh_overlong_dep_name}" --indeterminate)
    yukiihook_add_dependency_identity_fixture(_loader_token
        "\${ORIGIN}/$LIB/libyukiihook_dependency_token.so" --indeterminate)
    yukiihook_add_dependency_identity_fixture(_removed_alias
        "\${ORIGIN}/libyukiihook_dependency_alias.so" --remove-alias
        "$<TARGET_FILE_DIR:yukiihook_dependency_root_removed_alias>/libyukiihook_dependency_alias.so")
    yukiihook_add_dependency_identity_fixture(_bare_alias "" --indeterminate)
    yukiihook_add_dependency_identity_fixture(_bare_alias_decoy "" --late-alias)
    yukiihook_add_dependency_identity_fixture(_soname_alias_decoy "" --late-alias)
    foreach(suffix IN ITEMS _bare_alias _bare_alias_decoy _soname_alias_decoy)
        set_target_properties(yukiihook_dependency_real${suffix} PROPERTIES NO_SONAME TRUE)
        add_custom_command(TARGET yukiihook_dependency_real${suffix} POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E create_symlink
                "$<TARGET_FILE_NAME:yukiihook_dependency_real${suffix}>"
                "$<TARGET_FILE_DIR:yukiihook_dependency_real${suffix}>/libyukiihook_bare_alias.so"
            VERBATIM)
        # A bare DT_NEEDED alias can retain an image whose loader name has a
        # different basename.
        set_property(TARGET yukiihook_dependency_root${suffix} PROPERTY
            LINK_LIBRARIES -l:libyukiihook_bare_alias.so)
        target_link_directories(yukiihook_dependency_root${suffix} PRIVATE
            "$<TARGET_FILE_DIR:yukiihook_dependency_real${suffix}>")
        set_property(TARGET yukiihook_dependency_root${suffix} PROPERTY BUILD_RPATH
            "$<TARGET_FILE_DIR:yukiihook_dependency_real${suffix}>")
        add_dependencies(yukiihook_dependency_root${suffix} yukiihook_dependency_real${suffix})
    endforeach()
    foreach(suffix IN ITEMS _bare_alias_decoy _soname_alias_decoy)
        set_target_properties(yukiihook_dependency_interposing${suffix} PROPERTIES NO_SONAME TRUE)
        target_link_options(yukiihook_dependency_interposing${suffix} PRIVATE
            -Wl,-soname,libyukiihook_bare_alias.so)
    endforeach()
    # Link against an older name, then resolve that name through an alias to a
    # runtime image with a different SONAME, as after a library replacement.
    add_library(yukiihook_dependency_link_soname_alias SHARED test_duplicate_dependency.c)
    set_target_properties(yukiihook_dependency_link_soname_alias PROPERTIES
        C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF NO_SONAME TRUE)
    target_compile_definitions(yukiihook_dependency_link_soname_alias PRIVATE YH_DEPENDENCY_VALUE=10)
    target_link_options(yukiihook_dependency_link_soname_alias PRIVATE
        -Wl,-soname,libyukiihook_bare_alias.so)
    target_link_options(yukiihook_dependency_real_soname_alias_decoy PRIVATE
        -Wl,-soname,libyukiihook_runtime_identity.so)
    set_property(TARGET yukiihook_dependency_root_soname_alias_decoy PROPERTY
        LINK_LIBRARIES yukiihook_dependency_link_soname_alias)
    yukiihook_add_dependency_identity_fixture(_unrelated "" --unrelated)
    set_property(TARGET yukiihook_dependency_root_unrelated PROPERTY LINK_LIBRARIES "")
    target_link_options(yukiihook_dependency_root_unrelated PRIVATE -nostdlib)
    yukiihook_add_dependency_identity_fixture(_implicit "" --implicit)
    set_property(TARGET yukiihook_dependency_root_implicit PROPERTY LINK_LIBRARIES "")
    target_compile_definitions(yukiihook_dependency_root_implicit PRIVATE YH_DEPENDENCY_IMPORT=1)
    target_link_options(yukiihook_dependency_root_implicit PRIVATE -nostdlib)
    set(_yh_token_dirs lib lib32 lib64 libx32)
    if(CMAKE_LIBRARY_ARCHITECTURE)
        list(APPEND _yh_token_dirs "lib/${CMAKE_LIBRARY_ARCHITECTURE}")
    endif()
    foreach(_dir IN LISTS _yh_token_dirs)
        add_custom_command(TARGET yukiihook_dependency_root_loader_token POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E make_directory
                "$<TARGET_FILE_DIR:yukiihook_dependency_root_loader_token>/${_dir}"
            COMMAND ${CMAKE_COMMAND} -E create_symlink
                "$<TARGET_FILE:yukiihook_dependency_real_loader_token>"
                "$<TARGET_FILE_DIR:yukiihook_dependency_root_loader_token>/${_dir}/libyukiihook_dependency_token.so"
            VERBATIM)
    endforeach()
endif()

if((CMAKE_SYSTEM_NAME STREQUAL "Linux" OR ANDROID) AND YUKIIHOOK_TARGET_IS_INTEL)
    foreach(role IN ITEMS real interposing)
        add_library(yukiihook_opaque_${role} SHARED test_duplicate_dependency.c)
        target_compile_options(yukiihook_opaque_${role} PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endforeach()
    target_compile_definitions(yukiihook_opaque_real PRIVATE YH_DEPENDENCY_VALUE=10)
    target_compile_definitions(yukiihook_opaque_interposing PRIVATE YH_DEPENDENCY_VALUE=20)
    add_library(yukiihook_opaque_root SHARED test_dependency_opaque.c)
    target_compile_options(yukiihook_opaque_root PRIVATE -Wall -Wextra -Wpedantic -Werror)
    target_link_options(yukiihook_opaque_root PRIVATE -Wl,--no-as-needed)
    # The root has no exported witnesses. Its first dependency masks the second.
    target_link_libraries(yukiihook_opaque_root PRIVATE
        yukiihook_opaque_interposing yukiihook_opaque_real)
    add_executable(intel_dependency_opaque intel_dependency_opaque.cpp)
    set_target_properties(intel_dependency_opaque PROPERTIES
        CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON CXX_EXTENSIONS OFF)
    target_compile_options(intel_dependency_opaque PRIVATE ${_yh_test_cxx_flags})
    target_link_libraries(intel_dependency_opaque PRIVATE yukiihook_internal)
    add_dependencies(intel_dependency_opaque yukiihook_opaque_root)
    add_test(NAME intel_dependency_opaque COMMAND intel_dependency_opaque
        $<TARGET_FILE:yukiihook_opaque_real>
        $<TARGET_FILE:yukiihook_opaque_interposing>
        $<TARGET_FILE:yukiihook_opaque_root>)

    # Query the effective C++ flags per configuration. Searching the unevaluated
    # option list would mistake another configuration's full protection for this
    # configuration's branch-only protection.
    function(yukiihook_test_cet_mode config output)
        include(CheckCXXSourceCompiles)
        include(CMakePushCheckState)
        cmake_reset_check_state()
        set(CMAKE_REQUIRED_QUIET TRUE)
        set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
        set(CMAKE_TRY_COMPILE_CONFIGURATION "${config}")
        list(APPEND CMAKE_TRY_COMPILE_PLATFORM_VARIABLES CMAKE_CONFIGURATION_TYPES)
        _yukiihook_directory_probe_options(_options)
        if(NOT TARGET _yh_test_cet_options)
            add_library(_yh_test_cet_options INTERFACE IMPORTED)
        endif()
        set_property(TARGET _yh_test_cet_options PROPERTY INTERFACE_COMPILE_OPTIONS "${_options}")
        set(CMAKE_REQUIRED_LIBRARIES _yh_test_cet_options)
        foreach(_bit IN ITEMS 1 2)
            unset(_yh_test_cet_bit_${_bit} CACHE)
            check_cxx_source_compiles("
#if !defined(__CET__) || !(__CET__ & ${_bit})
#error missing CET feature
#endif
int yh_test_cet_probe(void);" _yh_test_cet_bit_${_bit})
        endforeach()
        set(_mode none)
        if(_yh_test_cet_bit_1 AND _yh_test_cet_bit_2)
            set(_mode full)
        elseif(_yh_test_cet_bit_1)
            set(_mode branch)
        elseif(_yh_test_cet_bit_2)
            set(_mode return)
        endif()
        set(${output} "${_mode}" PARENT_SCOPE)
    endfunction()

    add_library(intel_cet_crt_fixture SHARED
        "${CMAKE_CURRENT_SOURCE_DIR}/../cmake/runtime/android_crtbegin.cpp"
        cmake/cet_runtime/lifetime.cpp
        "${CMAKE_CURRENT_SOURCE_DIR}/../cmake/runtime/android_crtend.S")
    set(_yh_crt_asm_flags "")
    if(_yh_ptr_width EQUAL 4)
        list(APPEND _yh_crt_asm_flags -m32)
    else()
        list(APPEND _yh_crt_asm_flags -m64)
    endif()
    target_compile_options(intel_cet_crt_fixture PRIVATE
        "$<$<COMPILE_LANGUAGE:CXX>:${_yh_test_cxx_flags};-fexceptions;-fno-stack-protector>"
        "$<$<COMPILE_LANGUAGE:ASM>:${_yh_crt_asm_flags}>")
    get_property(_yh_cet_multi GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
    set(_yh_cet_configs "${CMAKE_BUILD_TYPE}")
    if(_yh_cet_multi)
        set(_yh_cet_configs "${CMAKE_CONFIGURATION_TYPES}")
    elseif(NOT _yh_cet_configs)
        set(_yh_cet_configs "__default__")
    endif()
    set(_yh_cet_ibt_configs 0)
    set(_yh_cet_shstk_configs 0)
    foreach(_yh_cfg IN LISTS _yh_cet_configs)
        set(_yh_cfg_condition "$<CONFIG:${_yh_cfg}>")
        if(_yh_cfg STREQUAL "__default__")
            set(_yh_cfg "")
            set(_yh_cfg_condition 1)
        endif()
        yukiihook_test_cet_mode("${_yh_cfg}" _yh_cet_mode)
        if(NOT _yh_cet_mode STREQUAL "none")
            target_compile_options(intel_cet_crt_fixture PRIVATE
                "$<$<AND:$<COMPILE_LANGUAGE:ASM>,${_yh_cfg_condition}>:SHELL:-fcf-protection=none -fcf-protection=${_yh_cet_mode}>")
        endif()
        # Sanitizer runtimes can change the final ELF notes. A sanitized
        # configuration must not suppress the check in other configurations.
        string(TOUPPER "${_yh_cfg}" _yh_cfg_upper)
        set(_yh_cet_flags "${CMAKE_C_FLAGS}" "${CMAKE_CXX_FLAGS}"
            "${CMAKE_C_FLAGS_${_yh_cfg_upper}}" "${CMAKE_CXX_FLAGS_${_yh_cfg_upper}}")
        if(_yh_cet_mode MATCHES "^(full|branch)$" AND
           NOT _yh_cet_flags MATCHES "fsanitize=" AND
           NOT (ANDROID AND ANDROID_SANITIZE MATCHES "(address|thread|undefined|hwaddress)"))
            list(APPEND _yh_cet_ibt_configs "${_yh_cfg_condition}")
        endif()
        if(_yh_cet_mode STREQUAL "full")
            list(APPEND _yh_cet_shstk_configs "${_yh_cfg_condition}")
        endif()
    endforeach()
    list(JOIN _yh_cet_ibt_configs "," _yh_cet_ibt_configs)
    list(JOIN _yh_cet_shstk_configs "," _yh_cet_shstk_configs)
    target_link_options(intel_cet_crt_fixture PRIVATE -nostartfiles)
    add_executable(intel_cet_crt_tests cmake/cet_runtime/host.cpp)
    target_compile_options(intel_cet_crt_tests PRIVATE ${_yh_test_cxx_flags})
    target_link_libraries(intel_cet_crt_tests PRIVATE ${CMAKE_DL_LIBS})
    add_dependencies(intel_cet_crt_tests intel_cet_crt_fixture)
    add_test(NAME intel_cet_crt_tests
        COMMAND intel_cet_crt_tests $<TARGET_FILE:intel_cet_crt_fixture>)
    set_tests_properties(intel_cet_crt_tests PROPERTIES TIMEOUT 20)
    find_program(_yh_cet_readelf NAMES llvm-readelf readelf)
    if(_yh_cet_readelf AND NOT _yh_cet_ibt_configs STREQUAL "0")
        set(_yh_cet_abi "x86_64")
        set(_yh_cet_require_shstk "$<OR:${_yh_cet_shstk_configs}>")
        if(_yh_ptr_width EQUAL 4)
            set(_yh_cet_abi "x86")
            set(_yh_cet_require_shstk OFF)
        endif()
        add_test(NAME intel_cet_crt_property_check
            COMMAND "${CMAKE_COMMAND}"
                "-DFILE=$<TARGET_FILE:intel_cet_crt_fixture>"
                "-DABI=${_yh_cet_abi}"
                "-DREQUIRE_SHSTK=${_yh_cet_require_shstk}"
                "-DREADELF=${_yh_cet_readelf}"
                -P "${CMAKE_CURRENT_SOURCE_DIR}/../cmake/CheckCetProperty.cmake")
        set_tests_properties(intel_cet_crt_property_check PROPERTIES
            DISABLED "$<NOT:$<OR:${_yh_cet_ibt_configs}>>")
    endif()
endif()

# End-to-end public engine integration and ABI/lifecycle suite.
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
set_tests_properties(engine_tests PROPERTIES
    WORKING_DIRECTORY "$<TARGET_FILE_DIR:yukiihook_dlopen_target>")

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
    set_tests_properties(gcs_fiber_tests PROPERTIES
        WORKING_DIRECTORY "$<TARGET_FILE_DIR:yukiihook_dlopen_target>")
endif()
