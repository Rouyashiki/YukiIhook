# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rouyashiki <https://rouyashiki.org>

if(NOT DEFINED REQUIRE_SHSTK)
    set(REQUIRE_SHSTK ON)
endif()
if(NOT DEFINED ABI OR NOT ABI MATCHES "^(x86|x86_64)$")
    message(FATAL_ERROR "Unsupported or missing ABI '${ABI}'; expected x86 or x86_64")
endif()
execute_process(COMMAND "${CMAKE_COMMAND}" -E env LC_ALL=C "${READELF}" --notes "${FILE}"
    RESULT_VARIABLE result OUTPUT_VARIABLE notes ERROR_VARIABLE error)
if(NOT result EQUAL 0)
    message(FATAL_ERROR "Cannot inspect CET properties: ${error}")
endif()
if(NOT notes MATCHES "x86 feature[^\n]*IBT")
    message(FATAL_ERROR "${FILE} lost the IBT property; inspect every linked runtime object")
endif()
if(ABI STREQUAL "x86_64" AND REQUIRE_SHSTK AND NOT notes MATCHES "x86 feature[^\n]*SHSTK")
    message(FATAL_ERROR "${FILE} lost the SHSTK property; inspect every linked runtime object")
endif()
if(ABI STREQUAL "x86" AND notes MATCHES "x86 feature[^\n]*SHSTK")
    message(FATAL_ERROR "${FILE} unexpectedly carries SHSTK on IA-32")
endif()
