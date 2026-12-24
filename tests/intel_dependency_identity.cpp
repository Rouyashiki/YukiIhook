// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <dlfcn.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>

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
  const bool remove_alias = argc == 6 && std::strcmp(argv[4], "--remove-alias") == 0;
  const bool late_alias = argc == 5 && std::strcmp(argv[4], "--late-alias") == 0;
  const bool unrelated = argc == 5 && std::strcmp(argv[4], "--unrelated") == 0;
  const bool implicit = argc == 5 && std::strcmp(argv[4], "--implicit") == 0;
  if (argc != 4 && !remove_alias && !late_alias && !unrelated && !implicit &&
      (argc != 5 || std::strcmp(argv[4], "--indeterminate") != 0))
    return fail("Expected fixture paths and a supported dependency mode");
  using Ref = yukiihook::x64_source::HandleRefResult;
  const auto expected = argc > 4 ? Ref::kIndeterminate : Ref::kYes;
  if (remove_alias && symlink(argv[1], argv[5]) != 0 && errno != EEXIST)
    return fail("Could not create the dependency alias");
  // Load the target first. Named dependencies mask its exports; the implicit
  // case retains it through a lazy binding from the global symbol scope.
  Module real{dlopen(argv[1], RTLD_NOW | (implicit ? RTLD_GLOBAL : RTLD_LOCAL))};
  Module interposing{nullptr};
  Module root{nullptr};
  if (late_alias) root.handle = dlopen(argv[3], RTLD_NOW | RTLD_LOCAL);
  interposing.handle = dlopen(argv[2], RTLD_NOW | RTLD_GLOBAL);
  if (!late_alias) root.handle = dlopen(argv[3], (implicit ? RTLD_LAZY : RTLD_NOW) | RTLD_LOCAL);
  if (real.handle == nullptr || interposing.handle == nullptr || root.handle == nullptr)
    return fail("Could not load dependency fixtures");
  void* target = dlsym(real.handle, "yh_duplicate_value");
  using Value = int (*)();
  auto value = reinterpret_cast<Value>(dlsym(root.handle, "yh_root_value"));
  if (target == nullptr || value == nullptr ||
      value() != (implicit     ? 10
                  : late_alias ? 30
                               : 20) ||
      dlsym(root.handle, "yh_duplicate_value") == target)
    return fail("Fixture did not interpose the relocation and mask the target witness");
  if (!unrelated && !real.close())
    return fail("Could not release the independent target reference");
  Dl_info info{};
  if (dladdr(target, &info) == 0) return fail("Root did not retain the real dependency");
  if (remove_alias && unlink(argv[5]) != 0) return fail("Could not remove the dependency alias");

  const auto result = yukiihook::x64_source::handle_references_image(
      root.handle, reinterpret_cast<uintptr_t>(target));
  if (!root.close()) return fail("Could not close the root reference");
  if (unrelated && (dladdr(target, &info) == 0 || !real.close()))
    return fail("Unrelated root close affected the independent target reference");
  if (dladdr(target, &info) != 0) return fail("Root close did not release the real dependency");
  if (result != expected)
    return fail("Interposed symbols or bounded metadata hid a real DT_NEEDED dependency");
  std::puts("PASS dependency identity remains conservative under symbol interposition");
  return 0;
}
