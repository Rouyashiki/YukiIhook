// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/pattern_scan.hpp"

#if YUKIIHOOK_ENABLE_PATTERN_SCAN

#if defined(__linux__)
#include <elf.h>
#include <link.h>
#include <sys/mman.h>
#endif

#if defined(__aarch64__) || defined(__ARM_NEON)
#include <arm_neon.h>
#define YUKIIHOOK_SCAN_HAS_NEON 1
#else
#define YUKIIHOOK_SCAN_HAS_NEON 0
#endif

#if defined(__SSE2__)
#include <emmintrin.h>
#define YUKIIHOOK_SCAN_HAS_SSE2 1
#else
#define YUKIIHOOK_SCAN_HAS_SSE2 0
#endif

#include <cstring>

#include "internal/arena.hpp"
#include "internal/bounds.hpp"
#include "internal/elf_header.hpp"
#include "internal/elf_sym.hpp"
#include "internal/patch_backend.hpp"
#include "internal/raw_sys.hpp"
#include "internal/sig_guard.hpp"
#include "internal/system_phdr.hpp"
#include "internal/x64_carrier.hpp"
#include "yukiihook.h"

#pragma GCC visibility push(hidden)

namespace yukiihook::pattern_scan {

namespace {

struct CompiledPattern {
  uint8_t bytes[kMaxPatternBytes]{};
  uint8_t masks[kMaxPatternBytes]{};
  size_t length = 0U;
  size_t anchor_index = SIZE_MAX;
};

[[nodiscard]] int hex_nibble(char ch) noexcept {
  if (ch >= '0' && ch <= '9') return ch - '0';
  if (ch >= 'a' && ch <= 'f') return 10 + (ch - 'a');
  if (ch >= 'A' && ch <= 'F') return 10 + (ch - 'A');
  return -1;
}

[[nodiscard]] bool parse_pattern_string(const char* pattern, CompiledPattern* out) noexcept {
  if (pattern == nullptr || out == nullptr) return false;
  *out = {};
  const char* p = pattern;
  while (*p != '\0') {
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
    if (*p == '\0') break;
    if (out->length >= kMaxPatternBytes) return false;

    const char c0 = *p++;
    const bool sep_next = (*p == '\0' || *p == ' ' || *p == '\t' || *p == '\r' || *p == '\n');
    if (c0 == '?' && sep_next) {
      out->bytes[out->length] = 0U;
      out->masks[out->length] = 0U;
      ++out->length;
      continue;
    }
    if (sep_next) return false;
    const char c1 = *p++;
    if (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') return false;

    uint8_t val = 0U;
    uint8_t mask = 0U;
    if (c0 != '?') {
      const int hi = hex_nibble(c0);
      if (hi < 0) return false;
      val |= static_cast<uint8_t>(hi << 4);
      mask |= 0xf0U;
    }
    if (c1 != '?') {
      const int lo = hex_nibble(c1);
      if (lo < 0) return false;
      val |= static_cast<uint8_t>(lo);
      mask |= 0x0fU;
    }
    out->bytes[out->length] = val;
    out->masks[out->length] = mask;
    if (mask == 0xffU && out->anchor_index == SIZE_MAX) {
      out->anchor_index = out->length;
    }
    ++out->length;
  }
  return out->length > 0U;
}

[[nodiscard]] bool compile_masked(const uint8_t* bytes, const uint8_t* masks, size_t len,
                                  CompiledPattern* out) noexcept {
  if (bytes == nullptr || masks == nullptr || out == nullptr || len == 0U ||
      len > kMaxPatternBytes) {
    return false;
  }
  *out = {};
  out->length = len;
  for (size_t i = 0U; i != len; ++i) {
    out->masks[i] = masks[i];
    out->bytes[i] = static_cast<uint8_t>(bytes[i] & masks[i]);
    if (masks[i] == 0xffU && out->anchor_index == SIZE_MAX) {
      out->anchor_index = i;
    }
  }
  return true;
}

[[nodiscard]] YUKIIHOOK_NO_SANITIZE_UNTAGGED_MEM bool match_at(
    const uint8_t* hay, const CompiledPattern& pat) noexcept {
  for (size_t k = 0U; k != pat.length; ++k) {
    if ((hay[k] & pat.masks[k]) != pat.bytes[k]) return false;
  }
  return true;
}

YUKIIHOOK_NO_SANITIZE_UNTAGGED_MEM void scan_contiguous_buffer(const uint8_t* buf, size_t buf_len,
                                                               uintptr_t report_base,
                                                               const CompiledPattern& pat,
                                                               size_t align_mask, bool thumb_bit,
                                                               void** out_matches, size_t capacity,
                                                               size_t* io_total) noexcept {
  if (buf == nullptr || buf_len < pat.length) return;
  const size_t candidates = buf_len - pat.length + 1U;
  const uintptr_t low_bit = thumb_bit ? uintptr_t{1} : uintptr_t{0};

  auto record_hit = [&](size_t pos) noexcept {
    const uintptr_t addr = report_base + pos;
    if ((addr & align_mask) != 0U) return;
    if (out_matches != nullptr && *io_total < capacity) {
      out_matches[*io_total] = reinterpret_cast<void*>(addr | low_bit);
    }
    ++(*io_total);
  };

  if (pat.anchor_index == SIZE_MAX) {
    for (size_t pos = 0U; pos < candidates; ++pos) {
      if (((report_base + pos) & align_mask) != 0U) continue;
      if (match_at(buf + pos, pat)) record_hit(pos);
    }
    return;
  }

  const size_t anchor = pat.anchor_index;
  const uint8_t anchor_byte = pat.bytes[anchor];
  size_t pos = 0U;

#if YUKIIHOOK_SCAN_HAS_NEON
  const uint8x16_t needle = vdupq_n_u8(anchor_byte);
  while (candidates - pos >= 16U) {
    const uint8x16_t chunk = vld1q_u8(buf + pos + anchor);
    const uint8x16_t cmp = vceqq_u8(chunk, needle);
    uint64_t lo = vgetq_lane_u64(vreinterpretq_u64_u8(cmp), 0);
    uint64_t hi = vgetq_lane_u64(vreinterpretq_u64_u8(cmp), 1);
    while (lo != 0ULL) {
      const unsigned lane = static_cast<unsigned>(__builtin_ctzll(lo) >> 3U);
      const size_t cand = pos + lane;
      if (((report_base + cand) & align_mask) == 0U && match_at(buf + cand, pat)) {
        record_hit(cand);
      }
      lo &= ~(uint64_t{0xff} << (lane * 8U));
    }
    while (hi != 0ULL) {
      const unsigned lane = static_cast<unsigned>(__builtin_ctzll(hi) >> 3U);
      const size_t cand = pos + 8U + lane;
      if (((report_base + cand) & align_mask) == 0U && match_at(buf + cand, pat)) {
        record_hit(cand);
      }
      hi &= ~(uint64_t{0xff} << (lane * 8U));
    }
    pos += 16U;
  }
#elif YUKIIHOOK_SCAN_HAS_SSE2
  const __m128i needle = _mm_set1_epi8(static_cast<char>(anchor_byte));
  while (candidates - pos >= 16U) {
    const __m128i chunk = _mm_loadu_si128(reinterpret_cast<const __m128i*>(buf + pos + anchor));
    unsigned mask = static_cast<unsigned>(_mm_movemask_epi8(_mm_cmpeq_epi8(chunk, needle)));
    while (mask != 0U) {
      const unsigned lane = static_cast<unsigned>(__builtin_ctz(mask));
      const size_t cand = pos + lane;
      if (((report_base + cand) & align_mask) == 0U && match_at(buf + cand, pat)) {
        record_hit(cand);
      }
      mask &= (mask - 1U);
    }
    pos += 16U;
  }
#endif

  for (; pos < candidates; ++pos) {
    if (buf[pos + anchor] == anchor_byte && ((report_base + pos) & align_mask) == 0U &&
        match_at(buf + pos, pat)) {
      record_hit(pos);
    }
  }
}

void scan_range_impl(uintptr_t start, size_t size, const CompiledPattern& pat, uint32_t flags,
                     void** out_matches, size_t capacity, size_t* io_total) noexcept {
  if (size < pat.length || start == 0U || start > UINTPTR_MAX - size) return;
  const size_t align_mask =
      (flags & YUKIIHOOK_C_SCAN_ALIGN_4) != 0U
          ? size_t{3}
          : ((flags & YUKIIHOOK_C_SCAN_ALIGN_2) != 0U ? size_t{1} : size_t{0});
  const bool thumb_bit = (flags & YUKIIHOOK_C_SCAN_THUMB_BIT) != 0U;
  const bool allow_xom = (flags & YUKIIHOOK_C_SCAN_ALLOW_XOM) != 0U;

  raw_sys::ScopedMteTagCheckOverride mte_tco;

#if YUKIIHOOK_ENABLE_SIG_GUARD
  // Fast direct scan under SigGuard when pages are directly readable.
  const size_t saved_total = *io_total;
  if (sig_guard::guarded_run([&]() noexcept {
        scan_contiguous_buffer(reinterpret_cast<const uint8_t*>(start), size, start, pat,
                               align_mask, thumb_bit, out_matches, capacity, io_total);
      })) {
    return;
  }
  *io_total = saved_total;
#endif

  // Fallback window-by-window scan across XOM or partially unmapped ranges.
  const size_t page_size = raw_sys::page_size();
  if (page_size == 0U) return;
  const size_t window_cap = page_size + kMaxPatternBytes;
  void* scratch = raw_sys::sys_mmap(nullptr, window_cap, PROT_READ | PROT_WRITE,
                                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0U);
  if (scratch == MAP_FAILED) return;
  auto* window = static_cast<uint8_t*>(scratch);
  auto read_window = [&](uintptr_t addr, uint8_t* dst, size_t len) noexcept -> bool {
    if (sig_guard::safe_read_bytes(addr, dst, len)) return true;
    if (!allow_xom) return false;
    if (yukiihook::detail::read_executable_bytes(addr, dst, len)) return true;
    size_t done = 0U;
    while (done < len) {
      const uintptr_t a = addr + done;
      const size_t p_rem = page_size - (a % page_size);
      const size_t chunk = (len - done) < p_rem ? (len - done) : p_rem;
      if (!sig_guard::safe_read_bytes(a, dst + done, chunk) &&
          !yukiihook::detail::read_executable_bytes(a, dst + done, chunk)) {
        return false;
      }
      done += chunk;
    }
    return true;
  };

  const uintptr_t end = start + size;
  uintptr_t cur = start;
  while (cur < end && (end - cur) >= pat.length) {
    const size_t page_rem = page_size - (cur % page_size);
    const size_t step = (end - cur) < page_rem ? static_cast<size_t>(end - cur) : page_rem;
    const size_t fetch = (end - cur) < (step + pat.length - 1U) ? static_cast<size_t>(end - cur)
                                                                : (step + pat.length - 1U);
    if (fetch >= pat.length && read_window(cur, window, fetch)) {
      const size_t sub_len = (step + pat.length - 1U) <= fetch ? (step + pat.length - 1U) : fetch;
      scan_contiguous_buffer(window, sub_len, cur, pat, align_mask, thumb_bit, out_matches,
                             capacity, io_total);
    } else if (fetch > step && step >= pat.length && read_window(cur, window, step)) {
      scan_contiguous_buffer(window, step, cur, pat, align_mask, thumb_bit, out_matches, capacity,
                             io_total);
    }
    if (cur > UINTPTR_MAX - step) break;
    cur += step;
  }
  (void)raw_sys::sys_munmap(scratch, window_cap);
}

#if defined(__linux__)
struct ScannedSpanTracker {
  struct Span {
    uintptr_t begin = 0U;
    uintptr_t end = 0U;
  };
  Span inline_spans[64]{};
  Span* dyn_spans = nullptr;
  size_t count = 0U;
  size_t dyn_cap = 0U;
  size_t dyn_bytes = 0U;

  ~ScannedSpanTracker() {
    if (dyn_spans != nullptr && dyn_bytes != 0U) {
      (void)raw_sys::sys_munmap(dyn_spans, dyn_bytes);
    }
  }

  void record_span(uintptr_t start, uintptr_t end) noexcept {
    const Span* arr = dyn_spans != nullptr ? dyn_spans : inline_spans;
    const size_t cur_cap = dyn_spans != nullptr ? dyn_cap : 64U;
    if (count >= cur_cap) {
      const size_t ps = raw_sys::page_size();
      const size_t next_cap = cur_cap * 2U;
      const size_t bytes = ((next_cap * sizeof(Span)) + ps - 1U) & ~(ps - 1U);
      void* mem = raw_sys::sys_mmap(nullptr, bytes, PROT_READ | PROT_WRITE,
                                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0U);
      if (mem == MAP_FAILED) return;
      memcpy(mem, arr, count * sizeof(Span));
      if (dyn_spans != nullptr && dyn_bytes != 0U) {
        (void)raw_sys::sys_munmap(dyn_spans, dyn_bytes);
      }
      dyn_spans = static_cast<Span*>(mem);
      dyn_cap = next_cap;
      dyn_bytes = bytes;
    }
    Span* dst = dyn_spans != nullptr ? dyn_spans : inline_spans;
    dst[count++] = {start, end};
  }

  void scan_unclaimed(uintptr_t start, size_t size, const CompiledPattern& pat, uint32_t flags,
                      void** out_matches, size_t capacity, size_t* io_total) noexcept {
    if (pat.length == 0U || size < pat.length || start > UINTPTR_MAX - size) return;
    const size_t tail = pat.length - 1U;
    const uintptr_t end_start = start + (size - tail);
    uintptr_t cur = start;
    while (cur < end_start) {
      const Span* arr = dyn_spans != nullptr ? dyn_spans : inline_spans;
      bool advanced = false;
      for (size_t i = 0U; i != count; ++i) {
        if (cur >= arr[i].begin && cur < arr[i].end) {
          cur = arr[i].end;
          advanced = true;
          break;
        }
      }
      if (advanced) continue;
      uintptr_t sub_end = end_start;
      for (size_t i = 0U; i != count; ++i) {
        if (arr[i].begin > cur && arr[i].begin < sub_end) {
          sub_end = arr[i].begin;
        }
      }
      record_span(cur, sub_end);
      scan_range_impl(cur, (sub_end - cur) + tail, pat, flags, out_matches, capacity, io_total);
      cur = sub_end;
    }
  }
};

void scan_elf_phdrs(uintptr_t load_bias, const ElfW(Phdr) * phdrs, size_t phnum,
                    const CompiledPattern& pat, uint32_t flags, void** out_matches, size_t capacity,
                    size_t* io_total, ScannedSpanTracker* tracker = nullptr) noexcept {
  if (phdrs == nullptr || phnum == 0U || phnum > 64U) return;
  const bool want_exec =
      (flags & YUKIIHOOK_C_SCAN_EXEC_ONLY) != 0U ||
      (flags & (YUKIIHOOK_C_SCAN_EXEC_ONLY | YUKIIHOOK_C_SCAN_READABLE_DATA)) == 0U;
  const bool want_data = (flags & YUKIIHOOK_C_SCAN_READABLE_DATA) != 0U;

  for (size_t i = 0U; i != phnum; ++i) {
    ElfW(Phdr) ph{};
    if (!sig_guard::safe_read_bytes(reinterpret_cast<uintptr_t>(&phdrs[i]), &ph, sizeof(ph)))
      continue;
    if (ph.p_type != PT_LOAD || ph.p_memsz < pat.length) continue;
    const bool is_exec = (ph.p_flags & PF_X) != 0U;
    const bool is_read = (ph.p_flags & PF_R) != 0U;
    if (!((want_exec && is_exec) || (want_data && is_read && !is_exec))) continue;
    const uintptr_t seg_start = load_bias + static_cast<uintptr_t>(ph.p_vaddr);
    const size_t seg_size = static_cast<size_t>(ph.p_memsz);
    if (seg_start == 0U || seg_start > UINTPTR_MAX - seg_size) continue;
    if (tracker != nullptr) {
      tracker->scan_unclaimed(seg_start, seg_size, pat, flags, out_matches, capacity, io_total);
    } else {
      scan_range_impl(seg_start, seg_size, pat, flags, out_matches, capacity, io_total);
    }
  }
}
#endif

[[nodiscard]] bool valid_scan_flags(uint32_t flags) noexcept {
  constexpr uint32_t kAll = YUKIIHOOK_C_SCAN_EXEC_ONLY | YUKIIHOOK_C_SCAN_READABLE_DATA |
                            YUKIIHOOK_C_SCAN_ALIGN_2 | YUKIIHOOK_C_SCAN_ALIGN_4 |
                            YUKIIHOOK_C_SCAN_ALLOW_XOM | YUKIIHOOK_C_SCAN_THUMB_BIT |
                            YUKIIHOOK_C_SCAN_PROVIDER;
  return (flags & ~kAll) == 0U;
}

}  // namespace

int32_t scan_pattern_range(const void* base, size_t size, const char* pattern, uint32_t flags,
                           void** out_matches, size_t capacity, size_t* out_total) noexcept {
  if (out_total != nullptr) *out_total = 0U;
  if (base == nullptr || pattern == nullptr || out_total == nullptr ||
      (capacity > 0U && out_matches == nullptr)) {
    return YUKIIHOOK_C_NULL_POINTER;
  }
  if (size == 0U || !valid_scan_flags(flags)) return YUKIIHOOK_C_INVALID_ARGUMENT;
  CompiledPattern compiled{};
  if (!parse_pattern_string(pattern, &compiled)) return YUKIIHOOK_C_INVALID_ARGUMENT;

  size_t total = 0U;
  scan_range_impl(reinterpret_cast<uintptr_t>(base), size, compiled, flags, out_matches, capacity,
                  &total);
  *out_total = total;
  if (total == 0U) return YUKIIHOOK_C_NOT_FOUND;
  return total <= capacity ? YUKIIHOOK_C_SUCCESS : YUKIIHOOK_C_INSUFFICIENT_CAPACITY;
}

int32_t scan_masked_range(const void* base, size_t size, const uint8_t* bytes, const uint8_t* masks,
                          size_t pattern_len, uint32_t flags, void** out_matches, size_t capacity,
                          size_t* out_total) noexcept {
  if (out_total != nullptr) *out_total = 0U;
  if (base == nullptr || bytes == nullptr || masks == nullptr || out_total == nullptr ||
      (capacity > 0U && out_matches == nullptr)) {
    return YUKIIHOOK_C_NULL_POINTER;
  }
  if (size == 0U || !valid_scan_flags(flags)) return YUKIIHOOK_C_INVALID_ARGUMENT;
  CompiledPattern compiled{};
  if (!compile_masked(bytes, masks, pattern_len, &compiled)) {
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }

  size_t total = 0U;
  scan_range_impl(reinterpret_cast<uintptr_t>(base), size, compiled, flags, out_matches, capacity,
                  &total);
  *out_total = total;
  if (total == 0U) return YUKIIHOOK_C_NOT_FOUND;
  return total <= capacity ? YUKIIHOOK_C_SUCCESS : YUKIIHOOK_C_INSUFFICIENT_CAPACITY;
}

int32_t scan_image(const char* lib_name, const char* pattern, uint32_t flags, void** out_matches,
                   size_t capacity, size_t* out_total) noexcept {
  if (out_total != nullptr) *out_total = 0U;
  if (pattern == nullptr || out_total == nullptr || (capacity > 0U && out_matches == nullptr)) {
    return YUKIIHOOK_C_NULL_POINTER;
  }
  if (flags == 0U) flags = YUKIIHOOK_C_SCAN_DEFAULT_CODE;
  if (!valid_scan_flags(flags)) return YUKIIHOOK_C_INVALID_ARGUMENT;
  CompiledPattern compiled{};
  if (!parse_pattern_string(pattern, &compiled)) return YUKIIHOOK_C_INVALID_ARGUMENT;

  size_t total = 0U;
  bool matched_any_image = false;

#if defined(__linux__)
  ScannedSpanTracker span_tracker{};
  if ((flags & YUKIIHOOK_C_SCAN_PROVIDER) != 0U) {
    image_provider_detail::ScopedProvider prov_guard;
    if (prov_guard.acquire() && prov_guard.table().iterate_images != nullptr) {
      const yukiihook_c_image_provider& prov = prov_guard.table();
      struct ProvScanCtx {
        const char* lib_name;
        const CompiledPattern* pat;
        uint32_t flags;
        void** out_matches;
        size_t capacity;
        size_t* total;
        bool* matched_image;
        ScannedSpanTracker* tracker;
      } ctx{lib_name, &compiled,          flags,        out_matches, capacity,
            &total,   &matched_any_image, &span_tracker};

      (void)prov.iterate_images(
          prov.context,
          [](const yukiihook_c_image_view* view, void* data) -> int {
            auto* c = static_cast<ProvScanCtx*>(data);
            if (view == nullptr || view->struct_size < sizeof(*view) ||
                (view->flags & YUKIIHOOK_C_IMAGE_FLAG_CLOSING) != 0U) {
              return 0;
            }
#if defined(__x86_64__) || defined(__i386__)
            if ((view->program_headers != nullptr && view->program_header_count != 0U &&
                 view->program_header_count <= UINT16_MAX &&
                 x64_carrier::is_carrier_phdr_image(
                     view->load_bias, static_cast<const ElfW(Phdr)*>(view->program_headers),
                     static_cast<uint16_t>(view->program_header_count))) ||
                (view->mapping_start != 0U && view->mapping_size != 0U &&
                 x64_carrier::contains_address_range(view->mapping_start, view->mapping_size))) {
              return 0;
            }
#endif
            if (c->lib_name != nullptr && c->lib_name[0] != '\0' &&
                !elf_sym::match_dso_name(view->name, c->lib_name)) {
              return 0;
            }
            *(c->matched_image) = true;
            if (view->program_headers != nullptr && view->program_header_count != 0U) {
              scan_elf_phdrs(view->load_bias, static_cast<const ElfW(Phdr)*>(view->program_headers),
                             view->program_header_count, *(c->pat), c->flags, c->out_matches,
                             c->capacity, c->total, c->tracker);
            } else if (view->mapping_start != 0U && view->mapping_size >= c->pat->length) {
              c->tracker->scan_unclaimed(view->mapping_start, view->mapping_size, *(c->pat),
                                         c->flags, c->out_matches, c->capacity, c->total);
            }
            return 0;
          },
          &ctx);
    }
  }

  {
    struct DlPhdrSnap {
      uintptr_t load_bias = 0U;
      const void* raw_phdr = nullptr;
      ElfW(Phdr) phdrs[64] {};
      size_t phnum = 0U;
    };
    struct SeenDlKey {
      uintptr_t load_bias = 0U;
      const void* raw_phdr = nullptr;
    };
    constexpr size_t kHeapBatch = 16U;
    void* heap_buf = arena::alloc_bytes(kHeapBatch * sizeof(DlPhdrSnap));
    DlPhdrSnap fallback_one{};
    DlPhdrSnap* snaps = heap_buf != nullptr ? static_cast<DlPhdrSnap*>(heap_buf) : &fallback_one;
    const size_t cap = heap_buf != nullptr ? kHeapBatch : 1U;

    SeenDlKey inline_seen[64]{};
    SeenDlKey* seen_keys = inline_seen;
    size_t seen_cap = 64U;
    size_t seen_count = 0U;
    bool seen_full = false;

    for (unsigned pass = 0U; pass < 512U; ++pass) {
      struct DlScanSnapCtx {
        const char* lib_name;
        DlPhdrSnap* snaps;
        size_t cap;
        const SeenDlKey* seen_keys;
        size_t seen_count;
        size_t count;
        bool has_more;
      } sctx{lib_name, snaps, cap, seen_keys, seen_count, 0U, false};

      (void)system_phdr::iterate(
          [](struct dl_phdr_info* info, size_t, void* data) -> int {
            auto* c = static_cast<DlScanSnapCtx*>(data);
            if (info == nullptr || info->dlpi_phdr == nullptr || info->dlpi_phnum == 0U ||
                info->dlpi_phnum > 64U) {
              return 0;
            }
            const uintptr_t bias = static_cast<uintptr_t>(info->dlpi_addr);
#if defined(__x86_64__) || defined(__i386__)
            if (x64_carrier::is_carrier_phdr_image(bias, info->dlpi_phdr, info->dlpi_phnum)) {
              return 0;
            }
#endif
            const void* raw_phdr = info->dlpi_phdr;
            for (size_t k = 0U; k != c->seen_count; ++k) {
              if (c->seen_keys[k].load_bias == bias && c->seen_keys[k].raw_phdr == raw_phdr) {
                return 0;
              }
            }
            const char* dname = info->dlpi_name;
            char exe_buf[1024]{};
            if ((dname == nullptr || dname[0] == '\0') && c->lib_name != nullptr &&
                c->lib_name[0] != '\0') {
              const uintptr_t probe_addr =
                  elf_sym::detail::first_load_addr(bias, info->dlpi_phdr, info->dlpi_phnum);
              if (bounds_detail::cached_main_exe_path(probe_addr, exe_buf, sizeof(exe_buf))) {
                dname = exe_buf;
              }
            }
            if (c->lib_name != nullptr && c->lib_name[0] != '\0' &&
                !elf_sym::match_dso_name(dname, c->lib_name)) {
              return 0;
            }
            if (c->count == c->cap) {
              c->has_more = true;
              return 1;
            }
            DlPhdrSnap& dst = c->snaps[c->count];
            dst.load_bias = bias;
            dst.raw_phdr = raw_phdr;
            dst.phnum = info->dlpi_phnum;
            if (!sig_guard::safe_read_bytes(reinterpret_cast<uintptr_t>(info->dlpi_phdr), dst.phdrs,
                                            dst.phnum * sizeof(ElfW(Phdr)))) {
              return 0;
            }
            ++c->count;
            return 0;
          },
          &sctx);

      const size_t snap_count = sctx.count <= cap ? sctx.count : cap;
      if (snap_count == 0U) break;
      if (seen_count + snap_count > seen_cap) {
        size_t next_cap = seen_cap * 2U;
        while (next_cap < seen_count + snap_count) next_cap *= 2U;
        auto* grown = static_cast<SeenDlKey*>(arena::alloc_bytes(next_cap * sizeof(SeenDlKey)));
        if (grown != nullptr) {
          memcpy(grown, seen_keys, seen_count * sizeof(SeenDlKey));
          if (seen_keys != inline_seen) arena::free_bytes(seen_keys);
          seen_keys = grown;
          seen_cap = next_cap;
        } else {
          seen_full = true;
        }
      }
      for (size_t s = 0U; s != snap_count; ++s) {
        if (seen_count < seen_cap) {
          seen_keys[seen_count++] = {snaps[s].load_bias, snaps[s].raw_phdr};
        } else {
          seen_full = true;
        }
        matched_any_image = true;
        scan_elf_phdrs(snaps[s].load_bias, snaps[s].phdrs, snaps[s].phnum, compiled, flags,
                       out_matches, capacity, &total, &span_tracker);
      }
      if (!sctx.has_more || seen_full) break;
    }
    if (seen_keys != inline_seen) arena::free_bytes(seen_keys);
    if (heap_buf != nullptr) arena::free_bytes(heap_buf);
  }

  if (!matched_any_image && lib_name != nullptr &&
      (elf_sym::match_dso_name("linker64", lib_name) ||
       elf_sym::match_dso_name("linker", lib_name) || strstr(lib_name, "linker") != nullptr)) {
    bounds_detail::RawProcReader reader("/proc/self/maps");
    if (reader.valid()) {
      char line[1536];
      bounds_detail::ParsedVma cur{};
      while (reader.next_line(line, sizeof(line))) {
        if (!bounds_detail::parse_maps_full_line(line, &cur)) continue;
        if (cur.offset != 0ULL || (cur.prot & PROT_READ) == 0 || cur.path[0] != '/') continue;
        if (!elf_sym::match_dso_name(cur.path, lib_name)) continue;
        bool valid_eh = false;
        uintptr_t load_bias = 0U;
        const ElfW(Phdr)* phdrs = nullptr;
        size_t phnum = 0U;
        (void)sig_guard::guarded_run([&]() noexcept {
          if (cur.end - cur.begin < sizeof(ElfW(Ehdr))) return;
          const auto* eh = reinterpret_cast<const ElfW(Ehdr)*>(cur.begin);
          if (!elf_detail::is_native_header(*eh) || eh->e_phentsize != sizeof(ElfW(Phdr)) ||
              eh->e_phnum == 0 || eh->e_phnum > 64U) {
            return;
          }
          const uint64_t avail = static_cast<uint64_t>(cur.end - cur.begin);
          const uint64_t ph_bytes = static_cast<uint64_t>(eh->e_phnum) * sizeof(ElfW(Phdr));
          if (static_cast<uint64_t>(eh->e_phoff) > avail ||
              ph_bytes > avail - static_cast<uint64_t>(eh->e_phoff)) {
            return;
          }
          phdrs = reinterpret_cast<const ElfW(Phdr)*>(cur.begin + eh->e_phoff);
          phnum = eh->e_phnum;
          uintptr_t min_v = UINTPTR_MAX;
          for (size_t i = 0U; i != phnum; ++i) {
            if (phdrs[i].p_type == PT_LOAD && phdrs[i].p_vaddr < min_v) {
              min_v = static_cast<uintptr_t>(phdrs[i].p_vaddr);
            }
          }
          if (min_v != UINTPTR_MAX) {
            const uintptr_t aligned_min =
                min_v & ~static_cast<uintptr_t>(raw_sys::page_size() - 1U);
            load_bias = cur.begin - aligned_min;
            valid_eh = true;
          }
        });
        if (valid_eh) {
          matched_any_image = true;
          scan_elf_phdrs(load_bias, phdrs, phnum, compiled, flags, out_matches, capacity, &total,
                         &span_tracker);
          break;
        }
      }
    }
  }
#else
  (void)lib_name;
  (void)matched_any_image;
#endif

  *out_total = total;
  if (lib_name != nullptr && lib_name[0] != '\0' && !matched_any_image) {
    return YUKIIHOOK_C_NOT_FOUND;
  }
  if (total == 0U) return YUKIIHOOK_C_NOT_FOUND;
  return total <= capacity ? YUKIIHOOK_C_SUCCESS : YUKIIHOOK_C_INSUFFICIENT_CAPACITY;
}

}  // namespace yukiihook::pattern_scan

#pragma GCC visibility pop

#endif  // YUKIIHOOK_ENABLE_PATTERN_SCAN
