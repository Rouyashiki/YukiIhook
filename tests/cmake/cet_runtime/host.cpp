// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <dlfcn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>

namespace {
void check(bool value, int line) {
  if (value) return;
  std::fprintf(stderr, "FAIL CET CRT lifetime line %d\n", line);
  std::abort();
}
#define CHECK(value) check((value), __LINE__)
}  // namespace

int main(int argc, char** argv) {
  CHECK(argc == 2);
  for (int iteration = 0; iteration != 8; ++iteration) {
    int events[16]{};
    int count = 0;
    int channel[2]{};
    CHECK(pipe(channel) == 0);
    void* module = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (module == nullptr) {
      std::fprintf(stderr, "%s\n", dlerror());
      return 1;
    }
    auto configure = reinterpret_cast<int (*)(int*, int*, int)>(dlsym(module, "yh_crt_configure"));
    CHECK(configure != nullptr && configure(events, &count, channel[1]) == 0);
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) _exit(0);
    int status = 0;
    CHECK(waitpid(child, &status, 0) == child && status == 0);
    char value = 0;
    CHECK(read(channel[0], &value, 1U) == 1 && value == 6);
    CHECK(count == 2 && events[0] == 4 && events[1] == 5);
    count = 0;
    CHECK(dlclose(module) == 0);
    if (count != 5 || events[0] != 7 || events[1] != 2 || events[2] != 1 || events[3] != 3 ||
        events[4] != 9) {
      std::fprintf(stderr, "CRT iteration=%d finalizers=%d events:", iteration, count);
      for (int i = 0; i < count && i < 16; ++i) std::fprintf(stderr, " %d", events[i]);
      std::fputc('\n', stderr);
    }
    CHECK(count == 5 && events[0] == 7 && events[1] == 2 && events[2] == 1 && events[3] == 3 &&
          events[4] == 9);
    CHECK(dlopen(argv[1], RTLD_NOW | RTLD_NOLOAD) == nullptr);
    child = fork();
    CHECK(child >= 0);
    if (child == 0) _exit(0);
    CHECK(waitpid(child, &status, 0) == child && status == 0 && count == 5);
    CHECK(close(channel[0]) == 0 && close(channel[1]) == 0);
  }
  {
    int events[16]{};
    int count = 0;
    void* module = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (module == nullptr) {
      std::fprintf(stderr, "%s\n", dlerror());
      return 1;
    }
    auto configure = reinterpret_cast<int (*)(int*, int*, int)>(dlsym(module, "yh_crt_configure"));
    CHECK(configure != nullptr && configure(events, &count, -1) == 0);
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) _exit(0);
    int status = 0;
    CHECK(waitpid(child, &status, 0) == child);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 1);
    CHECK(dlclose(module) == 0);
  }
  std::puts("PASS CRT DSO identity, static/atexit/priority/TLS finalization, fork and unload");
}
