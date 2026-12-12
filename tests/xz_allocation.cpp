// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <sys/mman.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>

#include "internal/raw_sys.hpp"

#define TEST_CHECK(cond)                                                              \
  do {                                                                                \
    if (!(cond)) {                                                                    \
      std::fprintf(stderr, "CHECK FAILED at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
      std::abort();                                                                   \
    }                                                                                 \
  } while (false)

// The mapping calls are inline. Compile just the decoder with local substitutes
// so ASan can also check the lifetime of each buffer.
namespace yukiihook::xz_minidec::raw_sys {
using ::yukiihook::raw_sys::page_size;

size_t attempts = 0;
size_t fail_at = 0;
size_t live = 0;
size_t live_bytes = 0;

void* sys_mmap(void*, size_t length, int, int, int, uint64_t) noexcept {
  if (++attempts == fail_at) return MAP_FAILED;
  void* ptr = std::calloc(1U, length);
  TEST_CHECK(ptr != nullptr);
  ++live;
  live_bytes += length;
  return ptr;
}

bool sys_munmap(void* ptr, size_t length) noexcept {
  TEST_CHECK(ptr != nullptr && live > 0U && live_bytes >= length);
  std::free(ptr);
  --live;
  live_bytes -= length;
  return true;
}
}  // namespace yukiihook::xz_minidec::raw_sys

#include "elf/xz_minidec.cpp"  // NOLINT(bugprone-suspicious-include)

namespace {

namespace xz = yukiihook::xz_minidec;
namespace allocations = xz::raw_sys;

// 65536 'A' bytes followed by 'Z', compressed with xz -T1 --check=crc32 --block-size=64KiB.
// The second block grows the output after the first index record has been stored.
constexpr uint8_t kStream[] = {
    0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36, 0x02, 0x00, 0x21, 0x01,
    0x16, 0x00, 0x00, 0x00, 0x74, 0x2f, 0xe5, 0xa3, 0xe0, 0xff, 0xff, 0x00, 0x4c, 0x5d, 0x00, 0x20,
    0xef, 0xfb, 0xbf, 0xfe, 0xa3, 0xb1, 0x5e, 0xe5, 0xf8, 0x3f, 0xb2, 0xaa, 0x26, 0x55, 0xf8, 0x68,
    0x70, 0x41, 0x70, 0x15, 0x0f, 0x8d, 0xfd, 0x1e, 0x4c, 0x1b, 0x8a, 0x42, 0xb7, 0x19, 0xf4, 0x69,
    0x18, 0x71, 0xae, 0x66, 0x23, 0x8a, 0x8a, 0x4d, 0x2f, 0xa3, 0x0d, 0xd9, 0x7f, 0xa6, 0xe3, 0x8c,
    0x23, 0x11, 0x53, 0xe0, 0x59, 0x18, 0xc5, 0x75, 0x8a, 0xe2, 0x77, 0xf8, 0xb6, 0x94, 0x7f, 0x0c,
    0x6a, 0xc0, 0xde, 0x74, 0x49, 0x64, 0x5c, 0x9e, 0x3a, 0xd1, 0x00, 0x00, 0x80, 0x06, 0x9b, 0xa0,
    0x02, 0x00, 0x21, 0x01, 0x16, 0x00, 0x00, 0x00, 0x74, 0x2f, 0xe5, 0xa3, 0x01, 0x00, 0x00, 0x5a,
    0x00, 0x00, 0x00, 0x00, 0x67, 0x57, 0xbc, 0x59, 0x00, 0x02, 0x64, 0x80, 0x80, 0x04, 0x15, 0x01,
    0xfb, 0xfb, 0xdc, 0x7a, 0x3e, 0x30, 0x0d, 0x8b, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x59, 0x5a,
};

void check_failure(const xz::MappedBuffer& out, const xz::XzScratchBuffers& scratch) {
  TEST_CHECK(out.data == nullptr && out.size == 0U && out.mapped_bytes == 0U);
  const size_t retained = (scratch.dec_buf.data != nullptr) + (scratch.idx_buf.data != nullptr);
  TEST_CHECK(allocations::live == retained);
  TEST_CHECK(allocations::live_bytes ==
             scratch.dec_buf.mapped_bytes + scratch.idx_buf.mapped_bytes);
}

size_t exercise(size_t fail_at) {
  allocations::attempts = 0;
  allocations::fail_at = fail_at;
  xz::MappedBuffer out;
  xz::XzScratchBuffers scratch;
  bool oom = false;
  if (fail_at != 0U) {
    TEST_CHECK(!xz::decompress_xz_preallocated(kStream, sizeof(kStream), &out, &scratch, &oom));
    TEST_CHECK(oom && allocations::attempts == fail_at);
    check_failure(out, scratch);
    allocations::fail_at = 0;

    // An invalid header never touches the index. Its previous OOM must not leak through.
    TEST_CHECK(
        !xz::decompress_xz_preallocated(kStream + 1U, sizeof(kStream) - 1U, &out, &scratch, &oom));
    TEST_CHECK(!oom);
    check_failure(out, scratch);
  }

  oom = true;
  TEST_CHECK(xz::decompress_xz_preallocated(kStream, sizeof(kStream), &out, &scratch, &oom));
  TEST_CHECK(!oom && out.data != nullptr && out.size == 65537U);
  for (size_t i = 0; i < 65536U; ++i) TEST_CHECK(out.data[i] == 'A');
  TEST_CHECK(out.data[65536U] == 'Z');
  TEST_CHECK(allocations::live == 3U);
  const size_t attempts = allocations::attempts;
  if (fail_at != 0U) return attempts;

  // A truncated footer must discard the old output and the partially decoded replacement.
  oom = true;
  TEST_CHECK(!xz::decompress_xz_preallocated(kStream, sizeof(kStream) - 1U, &out, &scratch, &oom));
  TEST_CHECK(!oom);
  check_failure(out, scratch);
  return attempts;
}

}  // namespace

int main() {
  const size_t attempts = exercise(0);
  TEST_CHECK(attempts >= 4U);
  TEST_CHECK(allocations::live == 0U && allocations::live_bytes == 0U);
  for (size_t i = 1; i <= attempts; ++i) {
    exercise(i);
    TEST_CHECK(allocations::live == 0U && allocations::live_bytes == 0U);
  }
  return 0;
}
