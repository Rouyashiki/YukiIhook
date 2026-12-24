// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <dlfcn.h>

#include <cstdio>

#include "internal/x64_source.hpp"

namespace {
struct Module {
  void* handle;
  ~Module() {
    if (handle != nullptr) (void)dlclose(handle);
  }
  bool close() {
    if (dlclose(handle) != 0) return false;
    handle = nullptr;
    return true;
  }
};

int fail(const char* message) {
  std::fprintf(stderr, "%s\n", message);
  return 1;
}
}  // namespace

int main(int argc, char** argv) {
  if (argc != 4) return fail("Expected real, interposing and opaque root fixture paths");
  Module real{dlopen(argv[1], RTLD_NOW | RTLD_LOCAL)};
  Module interposing{dlopen(argv[2], RTLD_NOW | RTLD_LOCAL)};
  Module root{dlopen(argv[3], RTLD_NOW | RTLD_LOCAL)};
  if (real.handle == nullptr || interposing.handle == nullptr || root.handle == nullptr)
    return fail("Could not load opaque dependency fixtures");
  void* target = dlsym(real.handle, "yh_duplicate_value");
  if (target == nullptr || dlsym(root.handle, "yh_duplicate_value") == target)
    return fail("A sibling did not mask the target witness");
  if (!real.close()) return fail("Could not release the independent target reference");
  Dl_info info{};
  if (dladdr(target, &info) == 0) return fail("Opaque root did not retain the real dependency");

  const auto result = yukiihook::x64_source::handle_references_image(
      root.handle, reinterpret_cast<uintptr_t>(target));
#if defined(__GLIBC__)
  constexpr auto expected = yukiihook::x64_source::HandleRefResult::kYes;
#else
  constexpr auto expected = yukiihook::x64_source::HandleRefResult::kIndeterminate;
#endif
  if (!root.close()) return fail("Could not close the opaque root");
  if (dladdr(target, &info) != 0) return fail("Opaque root close did not release the dependency");
  if (result != expected) return fail("Missing root exports hid a real DT_NEEDED dependency");
  std::puts("PASS opaque dependency root remains conservative under sibling interposition");
  return 0;
}
