// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#if defined(YH_DEPENDENCY_IMPORT)
extern int yh_duplicate_value(void);
#else
__attribute__((noinline)) int yh_duplicate_value(void) { return YH_DEPENDENCY_VALUE; }
#endif

#if defined(YH_DEPENDENCY_ROOT)
__attribute__((noinline)) int yh_root_value(void) { return yh_duplicate_value(); }
#endif
