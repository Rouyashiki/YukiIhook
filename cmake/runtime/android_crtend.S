// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <cet.h>
.section .eh_frame,"a",@progbits
#ifdef __x86_64__
.balign 8
#else
.balign 4
#endif
.long 0
.section .note.GNU-stack,"",@progbits
