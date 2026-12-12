// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "yukiihook.hpp"

namespace {
// ADL also considers this overload for a wrapper parameterized by Visitor.
template <typename T>
void operator&(T&) = delete;

struct Decision {
  operator int() const noexcept(!YH_TEST_CONVERSION) { return 1; }
  explicit operator bool() const = delete;
};

struct Visitor {
  void operator&() = delete;
  Decision operator()(const yukiihook_c_symbol_info&, const char*, const char*) const
      noexcept(!YH_TEST_THROWING) {
    return {};
  }
};
}  // namespace

#if YH_TEST_BY_NAME
void check_symbol_visitor(const char* name, yukiihook_c_symbol_visit_fn raw) {
  static_assert(noexcept(yukiihook::enumerate_symbols(name, Visitor{})));
  (void)yukiihook::enumerate_symbols(name, Visitor{});
  (void)yukiihook::enumerate_symbols(name, raw, nullptr);
}
#else
void check_image_visitor(const yukiihook::ImageView& view, yukiihook_c_symbol_visit_fn raw) {
  static_assert(noexcept(yukiihook::enumerate_image_symbols(view, Visitor{})));
  (void)yukiihook::enumerate_image_symbols(view, Visitor{});
  (void)yukiihook::enumerate_image_symbols(view, raw, nullptr);
}
#endif
