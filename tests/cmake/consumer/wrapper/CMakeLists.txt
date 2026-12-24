# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rouyashiki <https://rouyashiki.org>

find_package(YukiIhook CONFIG REQUIRED)
get_target_property(_sdk_type YukiIhook::yukiihook TYPE)
set(_sdk_type "${_sdk_type}" PARENT_SCOPE)
add_library(wrapped_sdk INTERFACE)
target_link_libraries(wrapped_sdk INTERFACE YukiIhook::yukiihook)
