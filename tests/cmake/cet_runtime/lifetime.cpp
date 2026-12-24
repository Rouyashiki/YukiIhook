// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <pthread.h>
#include <unistd.h>

#include <cerrno>
#include <cstdlib>

namespace {
int* events;
int* count;
int child_fd = -1;
void record(int value) {
  if (events != nullptr) events[(*count)++] = value;
}
struct Lifetime {
  ~Lifetime() { record(1); }
} lifetime;
void goodbye() { record(2); }
__attribute__((destructor(200))) void priority_destructor() { record(3); }
__attribute__((destructor)) void default_destructor() { record(7); }
void prepare() { record(4); }
void parent() { record(5); }
void write_byte_or_exit(int fd, char value) {
  for (;;) {
    const ssize_t written = write(fd, &value, 1U);
    if (written == 1) return;
    if (written < 0 && errno == EINTR) continue;
    _exit(1);
  }
}
void child() { write_byte_or_exit(child_fd, 6); }
}  // namespace

// Compiler runtime ABI override observes the late finalizer.
extern "C" __attribute__((visibility("hidden"))) void
__emutls_unregister_key() {  // NOLINT(bugprone-reserved-identifier)
  record(9);
}
extern "C" __attribute__((visibility("default"))) int yh_crt_configure(int* output, int* size,
                                                                       int fd) {
  events = output;
  count = size;
  child_fd = fd;
  return atexit(goodbye) | pthread_atfork(prepare, parent, child);
}
