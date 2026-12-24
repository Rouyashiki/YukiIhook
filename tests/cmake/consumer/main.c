// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <stdio.h>

int probe_abi(void);

int main(void) {
  const int result = probe_abi();
  if (result != 0) fprintf(stderr, "SDK consumer check failed at line %d\n", result);
  return result != 0;
}
