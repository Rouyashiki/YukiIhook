// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/xz_minidec.hpp"

#if YUKIIHOOK_ENABLE_DEBUGDATA_XZ

#include <sys/mman.h>

#include <cstring>

#include "internal/raw_sys.hpp"

#pragma GCC visibility push(hidden)

namespace yukiihook::xz_minidec {

MappedBuffer::MappedBuffer(MappedBuffer&& other) noexcept
    : data(other.data),
      size(other.size),
      mapped_bytes(other.mapped_bytes),
      last_alloc_oom(other.last_alloc_oom) {
  other.data = nullptr;
  other.size = 0;
  other.mapped_bytes = 0;
  other.last_alloc_oom = false;
}

MappedBuffer& MappedBuffer::operator=(MappedBuffer&& other) noexcept {
  if (this != &other) {
    reset();
    data = other.data;
    size = other.size;
    mapped_bytes = other.mapped_bytes;
    last_alloc_oom = other.last_alloc_oom;
    other.data = nullptr;
    other.size = 0;
    other.mapped_bytes = 0;
    other.last_alloc_oom = false;
  }
  return *this;
}

void MappedBuffer::reset() noexcept {
  if (data != nullptr && mapped_bytes != 0U) {
    (void)raw_sys::sys_munmap(data, mapped_bytes);
  }
  data = nullptr;
  size = 0;
  mapped_bytes = 0;
  last_alloc_oom = false;
}

bool MappedBuffer::reserve(size_t min_bytes) noexcept {
  last_alloc_oom = false;
  if (min_bytes <= mapped_bytes) return true;
  if (min_bytes > kMaxDecompressedBytes) return false;
  const size_t ps = raw_sys::page_size();
  size_t next_cap = mapped_bytes == 0U ? 65536U : mapped_bytes * 2U;
  while (next_cap < min_bytes) next_cap *= 2U;
  if (next_cap > kMaxDecompressedBytes) next_cap = kMaxDecompressedBytes;
  next_cap = (next_cap + ps - 1U) & ~(ps - 1U);
  void* mem = raw_sys::sys_mmap(nullptr, next_cap, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0U);
  if (mem == MAP_FAILED) {
    last_alloc_oom = true;
    return false;
  }
  if (data != nullptr && size != 0U) {
    memcpy(mem, data, size);
  }
  if (data != nullptr && mapped_bytes != 0U) {
    (void)raw_sys::sys_munmap(data, mapped_bytes);
  }
  data = static_cast<uint8_t*>(mem);
  mapped_bytes = next_cap;
  return true;
}

namespace detail {

namespace {

constexpr size_t kNumStates = 12U;
constexpr size_t kPosBitsMax = 4U;
constexpr size_t kPosStatesMax = 1U << kPosBitsMax;
constexpr size_t kLenToPosStates = 4U;
constexpr size_t kAlignSize = 16U;
constexpr size_t kStartPosModelIdx = 4U;
constexpr size_t kEndPosModelIdx = 14U;
constexpr size_t kFullDistances = 1U << (kEndPosModelIdx / 2U);

constexpr size_t kOffIsMatch = 0U;
constexpr size_t kOffIsRep = kOffIsMatch + (kNumStates * kPosStatesMax);
constexpr size_t kOffIsRepG0 = kOffIsRep + kNumStates;
constexpr size_t kOffIsRepG1 = kOffIsRepG0 + kNumStates;
constexpr size_t kOffIsRepG2 = kOffIsRepG1 + kNumStates;
constexpr size_t kOffIsRep0Long = kOffIsRepG2 + kNumStates;
constexpr size_t kOffPosSlot = kOffIsRep0Long + (kNumStates * kPosStatesMax);
constexpr size_t kOffSpecPos = kOffPosSlot + (kLenToPosStates * 64U);
constexpr size_t kOffAlign = kOffSpecPos + (kFullDistances - kEndPosModelIdx);
constexpr size_t kLenProbsCount = 2U + (kPosStatesMax * 8U) + (kPosStatesMax * 8U) + 256U;
constexpr size_t kOffMatchLen = kOffAlign + kAlignSize;
constexpr size_t kOffRepLen = kOffMatchLen + kLenProbsCount;
constexpr size_t kOffLiteral = kOffRepLen + kLenProbsCount;
static_assert(kOffLiteral + (768U << 4U) == kTotalProbs, "LZMA probability count mismatch");

[[nodiscard]] uint32_t read_u32_le(const uint8_t* p) noexcept {
  return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8U) |
         (static_cast<uint32_t>(p[2]) << 16U) | (static_cast<uint32_t>(p[3]) << 24U);
}

[[nodiscard]] uint64_t read_u64_le(const uint8_t* p) noexcept {
  return static_cast<uint64_t>(read_u32_le(p)) |
         (static_cast<uint64_t>(read_u32_le(p + 4U)) << 32U);
}

[[nodiscard]] bool read_vli(const uint8_t* buf, size_t limit, size_t* pos, uint64_t* out) noexcept {
  if (*pos >= limit) return false;
  uint64_t val = 0;
  unsigned shift = 0;
  for (unsigned i = 0; i != 9U; ++i) {
    if (*pos >= limit) return false;
    const uint8_t b = buf[(*pos)++];
    if (i > 0U && b == 0x00U) return false;
    val |= static_cast<uint64_t>(b & 0x7fU) << shift;
    if ((b & 0x80U) == 0U) {
      *out = val;
      return true;
    }
    shift += 7U;
  }
  return false;
}

struct RangeCoder {
  const uint8_t* ptr = nullptr;
  const uint8_t* end = nullptr;
  uint32_t range = 0xffffffffU;
  uint32_t code = 0U;
  bool corrupted = false;

  [[nodiscard]] bool init(const uint8_t* src, size_t len) noexcept {
    if (len < 5U || src[0] != 0x00U) return false;
    ptr = src + 5U;
    end = src + len;
    range = 0xffffffffU;
    code = (static_cast<uint32_t>(src[1]) << 24U) | (static_cast<uint32_t>(src[2]) << 16U) |
           (static_cast<uint32_t>(src[3]) << 8U) | static_cast<uint32_t>(src[4]);
    corrupted = false;
    return true;
  }

  void normalize() noexcept {
    if (range < 0x01000000U) {
      if (ptr >= end) {
        corrupted = true;
        return;
      }
      range <<= 8U;
      code = (code << 8U) | *ptr++;
    }
  }

  [[nodiscard]] uint32_t decode_bit(uint16_t* prob) noexcept {
    normalize();
    const uint32_t p = *prob;
    const uint32_t bound = (range >> 11U) * p;
    if (code < bound) {
      range = bound;
      *prob = static_cast<uint16_t>(p + ((2048U - p) >> 5U));
      return 0U;
    }
    range -= bound;
    code -= bound;
    *prob = static_cast<uint16_t>(p - (p >> 5U));
    return 1U;
  }

  [[nodiscard]] uint32_t decode_tree(uint16_t* tree, unsigned num_bits) noexcept {
    uint32_t m = 1U;
    for (unsigned i = 0; i != num_bits; ++i) {
      m = (m << 1U) | decode_bit(&tree[m]);
    }
    return m - (1U << num_bits);
  }

  [[nodiscard]] uint32_t decode_reverse_tree(uint16_t* tree, unsigned num_bits) noexcept {
    uint32_t m = 1U;
    uint32_t symbol = 0U;
    for (unsigned i = 0; i != num_bits; ++i) {
      const uint32_t bit = decode_bit(&tree[m]);
      m = (m << 1U) | bit;
      symbol |= bit << i;
    }
    return symbol;
  }

  [[nodiscard]] uint32_t decode_direct(unsigned num_bits) noexcept {
    uint32_t res = 0U;
    for (unsigned i = 0; i != num_bits; ++i) {
      normalize();
      range >>= 1U;
      const uint32_t t = (code - range) >> 31U;
      code -= range & (t - 1U);
      res = (res << 1U) | (1U - t);
    }
    return res;
  }
};

[[nodiscard]] uint32_t decode_len(RangeCoder& rc, uint16_t* len_probs,
                                  uint32_t pos_state) noexcept {
  if (rc.decode_bit(&len_probs[0]) == 0U) {
    return rc.decode_tree(&len_probs[2U + (static_cast<size_t>(pos_state) * 8U)], 3U);
  }
  if (rc.decode_bit(&len_probs[1]) == 0U) {
    return 8U +
           rc.decode_tree(
               &len_probs[2U + (kPosStatesMax * 8U) + (static_cast<size_t>(pos_state) * 8U)], 3U);
  }
  return 16U + rc.decode_tree(&len_probs[2U + (kPosStatesMax * 16U)], 8U);
}

[[nodiscard]] bool decode_lzma_chunk(Lzma2Decoder& dec, const uint8_t* comp, size_t comp_len,
                                     size_t uncomp_len, size_t dict_cap,
                                     MappedBuffer& out) noexcept {
  if (!dec.have_props || !out.reserve(out.size + uncomp_len)) return false;
  RangeCoder rc;
  if (!rc.init(comp, comp_len)) return false;

  const size_t target_end = out.size + uncomp_len;
  const uint32_t pos_mask = (1U << dec.pb) - 1U;
  const uint32_t lp_mask = (1U << dec.lp) - 1U;

  while (out.size < target_end) {
    if (rc.corrupted) return false;
    const size_t dict_pos = out.size - dec.dict_start;
    const uint32_t pos_state = static_cast<uint32_t>(dict_pos) & pos_mask;

    if (rc.decode_bit(&dec.probs[kOffIsMatch + (dec.state * kPosStatesMax) + pos_state]) == 0U) {
      const uint8_t prev_byte = dict_pos > 0U ? out.data[out.size - 1U] : 0U;
      const uint32_t lit_state =
          ((static_cast<uint32_t>(dict_pos) & lp_mask) << dec.lc) | (prev_byte >> (8U - dec.lc));
      uint16_t* lit_probs = &dec.probs[kOffLiteral + (size_t{768U} * lit_state)];
      uint32_t sym = 1U;
      if (dec.state >= 7U) {
        if (dec.rep0 > dict_pos) return false;
        uint32_t match_byte = out.data[out.size - dec.rep0];
        do {
          match_byte <<= 1U;
          const uint32_t match_bit = match_byte & 0x100U;
          const uint32_t bit = rc.decode_bit(&lit_probs[0x100U + match_bit + sym]);
          sym = (sym << 1U) | bit;
          if (match_bit != (bit << 8U)) break;
        } while (sym < 0x100U);
      }
      while (sym < 0x100U) {
        sym = (sym << 1U) | rc.decode_bit(&lit_probs[sym]);
      }
      out.data[out.size++] = static_cast<uint8_t>(sym);
      dec.state = dec.state < 4U ? 0U : (dec.state < 10U ? dec.state - 3U : dec.state - 6U);
      continue;
    }

    uint32_t len = 0U;
    if (rc.decode_bit(&dec.probs[kOffIsRep + dec.state]) != 0U) {
      if (rc.decode_bit(&dec.probs[kOffIsRepG0 + dec.state]) == 0U) {
        if (rc.decode_bit(&dec.probs[kOffIsRep0Long + (dec.state * kPosStatesMax) + pos_state]) ==
            0U) {
          if (dict_pos == 0U || dec.rep0 > dict_pos) return false;
          out.data[out.size] = out.data[out.size - dec.rep0];
          ++out.size;
          dec.state = dec.state < 7U ? 9U : 11U;
          continue;
        }
      } else {
        uint32_t dist = 0U;
        if (rc.decode_bit(&dec.probs[kOffIsRepG1 + dec.state]) == 0U) {
          dist = dec.rep1;
        } else {
          if (rc.decode_bit(&dec.probs[kOffIsRepG2 + dec.state]) == 0U) {
            dist = dec.rep2;
          } else {
            dist = dec.rep3;
            dec.rep3 = dec.rep2;
          }
          dec.rep2 = dec.rep1;
        }
        dec.rep1 = dec.rep0;
        dec.rep0 = dist;
      }
      len = 2U + decode_len(rc, &dec.probs[kOffRepLen], pos_state);
      dec.state = dec.state < 7U ? 8U : 11U;
    } else {
      dec.rep3 = dec.rep2;
      dec.rep2 = dec.rep1;
      dec.rep1 = dec.rep0;
      len = 2U + decode_len(rc, &dec.probs[kOffMatchLen], pos_state);
      dec.state = dec.state < 7U ? 7U : 10U;
      const uint32_t len_state = len - 2U < kLenToPosStates ? len - 2U : (kLenToPosStates - 1U);
      const uint32_t pos_slot =
          rc.decode_tree(&dec.probs[kOffPosSlot + (static_cast<size_t>(len_state) * 64U)], 6U);
      if (pos_slot < kStartPosModelIdx) {
        dec.rep0 = pos_slot + 1U;
      } else {
        const unsigned num_direct = (pos_slot >> 1U) - 1U;
        uint32_t dist = (2U | (pos_slot & 1U)) << num_direct;
        if (pos_slot < kEndPosModelIdx) {
          dist +=
              rc.decode_reverse_tree(&dec.probs[kOffSpecPos + dist - pos_slot - 1U], num_direct);
        } else {
          dist += rc.decode_direct(num_direct - 4U) << 4U;
          dist += rc.decode_reverse_tree(&dec.probs[kOffAlign], 4U);
        }
        dec.rep0 = dist + 1U;
      }
    }

    if (dec.rep0 == 0U || dec.rep0 > dict_pos || dec.rep0 > dict_cap ||
        out.size + len > target_end) {
      return false;
    }
    for (uint32_t i = 0; i != len; ++i) {
      const uint8_t b = out.data[out.size - dec.rep0];
      out.data[out.size++] = b;
    }
  }

  rc.normalize();
  return !rc.corrupted && rc.ptr == rc.end && rc.code == 0U;
}

[[nodiscard]] size_t check_bytes_for_type(uint8_t check_type, bool* ok) noexcept {
  *ok = true;
  switch (check_type) {
    case 0x00U:
      return 0U;
    case 0x01U:
      return 4U;
    case 0x04U:
      return 8U;
    case 0x0aU:
      return 32U;
    default:
      *ok = false;
      return 0U;
  }
}

[[nodiscard]] size_t decode_dict_size(uint8_t prop, bool* ok) noexcept {
  if (prop >= 40U) {
    *ok = false;
    return 0U;
  }
  const size_t base = 2U | (prop & 1U);
  const size_t sz = base << ((prop / 2U) + 11U);
  *ok = sz <= kMaxDictBytes;
  return sz;
}

}  // namespace

void Lzma2Decoder::init_block() noexcept {
  lc = 0;
  lp = 0;
  pb = 0;
  state = 0;
  rep0 = 1;
  rep1 = 1;
  rep2 = 1;
  rep3 = 1;
  have_props = false;
  need_dict_reset = true;
  need_state_reset = true;
  dict_start = 0;
}

void Lzma2Decoder::reset_state() noexcept {
  state = 0;
  rep0 = 1;
  rep1 = 1;
  rep2 = 1;
  rep3 = 1;
  const size_t lit_probs = 768U << (lc + lp);
  const size_t used = kOffLiteral + lit_probs;
  for (size_t i = 0; i != used; ++i) probs[i] = 1024U;
}

uint32_t crc32_calc(const uint8_t* buf, size_t len) noexcept {
  uint32_t crc = 0xffffffffU;
  for (size_t i = 0; i != len; ++i) {
    crc ^= buf[i];
    for (unsigned b = 0; b != 8U; ++b) {
      crc = (crc >> 1U) ^ (0xedb88320U & (0U - (crc & 1U)));
    }
  }
  return ~crc;
}

uint64_t crc64_calc(const uint8_t* buf, size_t len) noexcept {
  uint64_t crc = 0xffffffffffffffffULL;
  for (size_t i = 0; i != len; ++i) {
    crc ^= static_cast<uint64_t>(buf[i]);
    for (unsigned b = 0; b != 8U; ++b) {
      crc = (crc >> 1U) ^ (0xc96c5795d7870f42ULL & (0ULL - (crc & 1ULL)));
    }
  }
  return ~crc;
}

void apply_bcj(BcjFilter filter, uint32_t start_offset, uint8_t* data, size_t size) noexcept {
  if (filter == BcjFilter::None || size < 4U) return;
  if (filter == BcjFilter::Arm64) {
    const size_t limit = size & ~size_t{3U};
    for (size_t i = 0; i + 4U <= limit; i += 4U) {
      const uint32_t pc = start_offset + static_cast<uint32_t>(i);
      uint32_t insn = read_u32_le(data + i);
      if ((insn >> 26U) == 0x25U) {
        const uint32_t src = insn & 0x03ffffffU;
        const uint32_t dest = src - (pc >> 2U);
        insn = 0x94000000U | (dest & 0x03ffffffU);
        data[i + 0] = static_cast<uint8_t>(insn);
        data[i + 1] = static_cast<uint8_t>(insn >> 8U);
        data[i + 2] = static_cast<uint8_t>(insn >> 16U);
        data[i + 3] = static_cast<uint8_t>(insn >> 24U);
      } else if ((insn & 0x9f000000U) == 0x90000000U) {
        const uint32_t src = ((insn >> 29U) & 3U) | ((insn >> 3U) & 0x001ffffcU);
        if (((src + 0x00020000U) & 0x001c0000U) == 0U) {
          const uint32_t dest = src - (pc >> 12U);
          insn &= 0x9000001fU;
          insn |= (dest & 3U) << 29U;
          insn |= (dest & 0x0003fffcU) << 3U;
          insn |= (0U - (dest & 0x00020000U)) & 0x00e00000U;
          data[i + 0] = static_cast<uint8_t>(insn);
          data[i + 1] = static_cast<uint8_t>(insn >> 8U);
          data[i + 2] = static_cast<uint8_t>(insn >> 16U);
          data[i + 3] = static_cast<uint8_t>(insn >> 24U);
        }
      }
    }
    return;
  }
  if (filter == BcjFilter::Arm) {
    const size_t limit = size & ~size_t{3U};
    for (size_t i = 0; i + 4U <= limit; i += 4U) {
      if (data[i + 3] == 0xebU) {
        uint32_t src = (static_cast<uint32_t>(data[i + 2]) << 16U) |
                       (static_cast<uint32_t>(data[i + 1]) << 8U) | data[i + 0];
        src <<= 2U;
        const uint32_t dest = (src - (start_offset + static_cast<uint32_t>(i) + 8U)) >> 2U;
        data[i + 0] = static_cast<uint8_t>(dest);
        data[i + 1] = static_cast<uint8_t>(dest >> 8U);
        data[i + 2] = static_cast<uint8_t>(dest >> 16U);
      }
    }
    return;
  }
  if (filter == BcjFilter::ArmThumb) {
    for (size_t i = 0; i + 4U <= size; i += 2U) {
      if ((data[i + 1] & 0xf8U) == 0xf0U && (data[i + 3] & 0xf8U) == 0xf8U) {
        uint32_t src = (static_cast<uint32_t>(data[i + 1] & 0x07U) << 19U) |
                       (static_cast<uint32_t>(data[i + 0]) << 11U) |
                       (static_cast<uint32_t>(data[i + 3] & 0x07U) << 8U) | data[i + 2];
        src <<= 1U;
        const uint32_t dest = (src - (start_offset + static_cast<uint32_t>(i) + 4U)) >> 1U;
        data[i + 1] = static_cast<uint8_t>(0xf0U | ((dest >> 19U) & 0x07U));
        data[i + 0] = static_cast<uint8_t>(dest >> 11U);
        data[i + 3] = static_cast<uint8_t>(0xf8U | ((dest >> 8U) & 0x07U));
        data[i + 2] = static_cast<uint8_t>(dest);
        i += 2U;
      }
    }
    return;
  }
  if (filter == BcjFilter::X86) {
    if (size < 5U) return;
    static constexpr bool kMaskToAllowed[8] = {true, true, true, false, true, false, false, false};
    static constexpr unsigned kMaskToBitNumber[8] = {0U, 1U, 2U, 2U, 3U, 3U, 3U, 3U};
    uint32_t prev_mask = 0;
    size_t prev_pos = static_cast<size_t>(-5);
    for (size_t i = 0; i <= size - 5U; ++i) {
      if ((data[i] & 0xfeU) != 0xe8U) continue;
      const size_t d = i - prev_pos;
      prev_pos = i;
      if (d > 3U) {
        prev_mask = 0;
      } else {
        prev_mask = (prev_mask << (d - 1U)) & 7U;
        if (prev_mask != 0U) {
          const uint8_t b = data[i + 4U - kMaskToBitNumber[prev_mask]];
          if (!kMaskToAllowed[prev_mask] || b == 0x00U || b == 0xffU) {
            prev_mask = (prev_mask << 1U) | 1U;
            continue;
          }
        }
      }
      if (data[i + 4U] == 0x00U || data[i + 4U] == 0xffU) {
        uint32_t src = (static_cast<uint32_t>(data[i + 4U]) << 24U) |
                       (static_cast<uint32_t>(data[i + 3U]) << 16U) |
                       (static_cast<uint32_t>(data[i + 2U]) << 8U) | data[i + 1U];
        uint32_t dest = 0;
        for (;;) {
          dest = src - (start_offset + static_cast<uint32_t>(i) + 5U);
          if (prev_mask == 0U) break;
          const unsigned idx = kMaskToBitNumber[prev_mask];
          const uint8_t b = static_cast<uint8_t>(dest >> (24U - idx * 8U));
          if (b != 0x00U && b != 0xffU) break;
          src = dest ^ ((1U << (32U - idx * 8U)) - 1U);
        }
        dest &= 0x01ffffffU;
        dest |= (0U - (dest & 0x01000000U));
        data[i + 1U] = static_cast<uint8_t>(dest);
        data[i + 2U] = static_cast<uint8_t>(dest >> 8U);
        data[i + 3U] = static_cast<uint8_t>(dest >> 16U);
        data[i + 4U] = static_cast<uint8_t>(0U - ((dest >> 24U) & 1U));
        prev_mask = 0U;
        i += 4U;
      } else {
        prev_mask = (prev_mask << 1U) | 1U;
      }
    }
  }
}

bool decode_lzma2_stream(Lzma2Decoder& dec, size_t dict_cap, const uint8_t* src, size_t limit,
                         size_t* pos_io, MappedBuffer& out) noexcept {
  size_t pos = *pos_io;
  dec.need_dict_reset = true;
  dec.need_state_reset = true;
  dec.have_props = false;
  dec.dict_start = out.size;

  for (;;) {
    if (pos >= limit) return false;
    const uint8_t ctrl = src[pos++];
    if (ctrl == 0x00U) {
      *pos_io = pos;
      return true;
    }
    if (ctrl == 0x01U || ctrl == 0x02U) {
      if (ctrl == 0x02U && dec.need_dict_reset) return false;
      if (ctrl == 0x01U) {
        dec.dict_start = out.size;
        dec.need_dict_reset = false;
        dec.need_state_reset = true;
        dec.have_props = false;
      }
      if (limit - pos < 2U) return false;
      const size_t chunk_len =
          ((static_cast<size_t>(src[pos]) << 8U) | static_cast<size_t>(src[pos + 1U])) + 1U;
      pos += 2U;
      if (chunk_len > limit - pos || chunk_len > SIZE_MAX - out.size ||
          !out.reserve(out.size + chunk_len) || out.data == nullptr) {
        return false;
      }
      memcpy(out.data + out.size, src + pos, chunk_len);
      out.size += chunk_len;
      pos += chunk_len;
      continue;
    }
    if ((ctrl & 0x80U) == 0U) return false;

    const unsigned mode = (ctrl >> 5U) & 3U;
    if (dec.need_dict_reset && mode < 3U) return false;
    if (dec.need_state_reset && mode == 0U) return false;
    if (limit - pos < 4U) return false;
    const size_t uncomp_len =
        ((static_cast<size_t>(ctrl & 0x1fU) << 16U) | (static_cast<size_t>(src[pos]) << 8U) |
         static_cast<size_t>(src[pos + 1U])) +
        1U;
    const size_t comp_len =
        ((static_cast<size_t>(src[pos + 2U]) << 8U) | static_cast<size_t>(src[pos + 3U])) + 1U;
    pos += 4U;

    if (mode >= 2U) {
      if (pos >= limit) return false;
      uint32_t props = src[pos++];
      if (props >= 9U * 5U * 5U) return false;
      const uint32_t lc = props % 9U;
      props /= 9U;
      const uint32_t lp = props % 5U;
      const uint32_t pb = props / 5U;
      if (lc + lp > 4U) return false;
      dec.lc = lc;
      dec.lp = lp;
      dec.pb = pb;
      dec.have_props = true;
    }
    if (!dec.have_props) return false;
    if (mode == 3U) {
      dec.dict_start = out.size;
      dec.need_dict_reset = false;
    }
    if (mode >= 1U) {
      dec.reset_state();
      dec.need_state_reset = false;
    }

    if (comp_len > limit - pos) return false;
    if (!decode_lzma_chunk(dec, src + pos, comp_len, uncomp_len, dict_cap, out)) return false;
    pos += comp_len;
  }
}

void sha256_calc(const uint8_t* data, size_t len, uint8_t out[32]) noexcept {
  static constexpr uint32_t kK[64] = {
      0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U,
      0xab1c5ed5U, 0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU,
      0x9bdc06a7U, 0xc19bf174U, 0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU,
      0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU, 0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
      0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U, 0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU,
      0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U, 0xa2bfe8a1U, 0xa81a664bU,
      0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U, 0x19a4c116U,
      0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
      0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U,
      0xc67178f2U};
  uint32_t h[8] = {0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
                   0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U};
  auto rotr = [](uint32_t x, unsigned n) noexcept -> uint32_t {
    return (x >> n) | (x << (32U - n));
  };
  auto compress = [&](const uint8_t block[64]) noexcept {
    uint32_t w[64]{};
    for (size_t i = 0U; i != 16U; ++i) {
      w[i] = (uint32_t{block[i * 4U]} << 24U) | (uint32_t{block[i * 4U + 1U]} << 16U) |
             (uint32_t{block[i * 4U + 2U]} << 8U) | uint32_t{block[i * 4U + 3U]};
    }
    for (size_t i = 16U; i != 64U; ++i) {
      const uint32_t s0 = rotr(w[i - 15U], 7U) ^ rotr(w[i - 15U], 18U) ^ (w[i - 15U] >> 3U);
      const uint32_t s1 = rotr(w[i - 2U], 17U) ^ rotr(w[i - 2U], 19U) ^ (w[i - 2U] >> 10U);
      w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (size_t i = 0U; i != 64U; ++i) {
      const uint32_t s1 = rotr(e, 6U) ^ rotr(e, 11U) ^ rotr(e, 25U);
      const uint32_t ch = (e & f) ^ ((~e) & g);
      const uint32_t t1 = hh + s1 + ch + kK[i] + w[i];
      const uint32_t s0 = rotr(a, 2U) ^ rotr(a, 13U) ^ rotr(a, 22U);
      const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      const uint32_t t2 = s0 + maj;
      hh = g;
      g = f;
      f = e;
      e = d + t1;
      d = c;
      c = b;
      b = a;
      a = t1 + t2;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += hh;
  };
  size_t off = 0U;
  while (len - off >= 64U) {
    compress(data + off);
    off += 64U;
  }
  uint8_t tail[128]{};
  const size_t rem = len - off;
  if (rem != 0U) memcpy(tail, data + off, rem);
  tail[rem] = 0x80U;
  const size_t pad_blocks = rem >= 56U ? 2U : 1U;
  const uint64_t bit_len = static_cast<uint64_t>(len) * 8ULL;
  const size_t len_off = pad_blocks * 64U - 8U;
  for (size_t i = 0U; i != 8U; ++i) {
    tail[len_off + i] = static_cast<uint8_t>(bit_len >> (56U - i * 8U));
  }
  compress(tail);
  if (pad_blocks == 2U) compress(tail + 64U);
  for (size_t i = 0U; i != 8U; ++i) {
    out[i * 4U] = static_cast<uint8_t>(h[i] >> 24U);
    out[i * 4U + 1U] = static_cast<uint8_t>(h[i] >> 16U);
    out[i * 4U + 2U] = static_cast<uint8_t>(h[i] >> 8U);
    out[i * 4U + 3U] = static_cast<uint8_t>(h[i]);
  }
}

}  // namespace detail

bool decompress_xz_preallocated(const uint8_t* src, size_t src_len, MappedBuffer* out,
                                XzScratchBuffers* scratch, bool* oom_out) noexcept {
  if (oom_out != nullptr) *oom_out = false;
  if (src == nullptr || out == nullptr || scratch == nullptr || src_len < 24U) {
    if (out != nullptr) out->reset();
    return false;
  }
  out->reset();
  scratch->dec_buf.last_alloc_oom = false;
  scratch->idx_buf.last_alloc_oom = false;

  constexpr uint8_t kXzMagic[6] = {0xfdU, '7', 'z', 'X', 'Z', 0x00U};

  scratch->dec_buf.size = 0U;
  if (!scratch->dec_buf.reserve(sizeof(detail::Lzma2Decoder))) {
    if (oom_out != nullptr) *oom_out = scratch->dec_buf.last_alloc_oom;
    return false;
  }
  auto* dec = reinterpret_cast<detail::Lzma2Decoder*>(scratch->dec_buf.data);

  bool success = true;
  bool saw_stream = false;
  size_t pos = 0U;

  while (pos < src_len) {
    if (src_len - pos < 24U) {
      success = false;
      break;
    }
    const uint8_t sflags0 = src[pos + 6U];
    const uint8_t sflags1 = src[pos + 7U];
    if (memcmp(src + pos, kXzMagic, 6U) != 0 || sflags0 != 0x00U || (sflags1 & 0xf0U) != 0x00U ||
        detail::crc32_calc(src + pos + 6U, 2U) != detail::read_u32_le(src + pos + 8U)) {
      success = false;
      break;
    }

    bool check_ok = false;
    const uint8_t check_type = sflags1 & 0x0fU;
    const size_t check_len = detail::check_bytes_for_type(check_type, &check_ok);
    if (!check_ok) {
      success = false;
      break;
    }

    pos += 12U;
    saw_stream = true;
    uint64_t block_count = 0U;
    bool saw_index = false;
    struct IndexExpectation {
      uint64_t unpadded;
      uint64_t uncomp;
    };
    MappedBuffer& idx_expect_buf = scratch->idx_buf;
    idx_expect_buf.size = 0U;

    while (pos < src_len) {
      const uint8_t hdr_indicator = src[pos];
      if (hdr_indicator == 0x00U) {
        const size_t index_start = pos++;
        uint64_t num_records = 0U;
        if (!detail::read_vli(src, src_len, &pos, &num_records) || num_records != block_count) {
          success = false;
          break;
        }
        const auto* expected_recs = reinterpret_cast<const IndexExpectation*>(idx_expect_buf.data);
        for (uint64_t r = 0U; r != num_records; ++r) {
          uint64_t unpadded_sz = 0U;
          uint64_t uncomp_sz = 0U;
          if (!detail::read_vli(src, src_len, &pos, &unpadded_sz) || unpadded_sz < 5ULL ||
              !detail::read_vli(src, src_len, &pos, &uncomp_sz) || expected_recs == nullptr ||
              unpadded_sz != expected_recs[r].unpadded || uncomp_sz != expected_recs[r].uncomp) {
            success = false;
            break;
          }
        }
        if (!success) break;

        const size_t idx_pad = (4U - ((pos - index_start) & 3U)) & 3U;
        if (idx_pad > src_len - pos || src_len - pos - idx_pad < 4U) {
          success = false;
          break;
        }
        for (size_t p = 0U; p != idx_pad; ++p) {
          if (src[pos + p] != 0x00U) {
            success = false;
            break;
          }
        }
        if (!success) break;
        pos += idx_pad;

        const size_t index_body_len = pos - index_start;
        if (detail::crc32_calc(src + index_start, index_body_len) !=
            detail::read_u32_le(src + pos)) {
          success = false;
          break;
        }
        pos += 4U;
        const size_t index_size = pos - index_start;

        if (src_len - pos < 12U) {
          success = false;
          break;
        }
        const uint32_t footer_crc = detail::read_u32_le(src + pos);
        const uint32_t backward_words = detail::read_u32_le(src + pos + 4U);
        const uint64_t backward_size = (static_cast<uint64_t>(backward_words) + 1ULL) * 4ULL;
        if (detail::crc32_calc(src + pos + 4U, 6U) != footer_crc ||
            backward_size != static_cast<uint64_t>(index_size) || src[pos + 8U] != sflags0 ||
            src[pos + 9U] != sflags1 || src[pos + 10U] != 'Y' || src[pos + 11U] != 'Z') {
          success = false;
          break;
        }
        pos += 12U;
        saw_index = true;
        break;
      }

      const size_t hdr_size = (static_cast<size_t>(hdr_indicator) + 1U) * 4U;
      if (hdr_size < 8U || hdr_size > 1024U || hdr_size > src_len - pos) {
        success = false;
        break;
      }
      if (detail::crc32_calc(src + pos, hdr_size - 4U) !=
          detail::read_u32_le(src + pos + hdr_size - 4U)) {
        success = false;
        break;
      }

      size_t hpos = pos + 1U;
      const size_t hlimit = pos + hdr_size - 4U;
      const uint8_t bflags = src[hpos++];
      if ((bflags & 0x3cU) != 0U) {
        success = false;
        break;
      }
      const unsigned num_filters = (bflags & 0x03U) + 1U;
      if (num_filters > 2U) {
        success = false;
        break;
      }
      const bool have_hdr_comp_sz = (bflags & 0x40U) != 0U;
      const bool have_hdr_uncomp_sz = (bflags & 0x80U) != 0U;
      uint64_t hdr_comp_sz = 0;
      uint64_t hdr_uncomp_sz = 0;
      if (have_hdr_comp_sz && !detail::read_vli(src, hlimit, &hpos, &hdr_comp_sz)) {
        success = false;
        break;
      }
      if (have_hdr_uncomp_sz && !detail::read_vli(src, hlimit, &hpos, &hdr_uncomp_sz)) {
        success = false;
        break;
      }

      detail::BcjFilter bcj = detail::BcjFilter::None;
      uint32_t bcj_start = 0U;
      size_t dict_cap = 0U;
      bool saw_lzma2 = false;

      for (unsigned f = 0; f != num_filters; ++f) {
        uint64_t fid = 0;
        uint64_t psize = 0;
        if (!detail::read_vli(src, hlimit, &hpos, &fid) ||
            !detail::read_vli(src, hlimit, &hpos, &psize) || psize > hlimit - hpos) {
          success = false;
          break;
        }
        if (fid == 0x21ULL) {
          if (f + 1U != num_filters || psize != 1ULL) {
            success = false;
            break;
          }
          bool dict_ok = false;
          dict_cap = detail::decode_dict_size(src[hpos], &dict_ok);
          if (!dict_ok) {
            success = false;
            break;
          }
          saw_lzma2 = true;
        } else if (f == 0U && num_filters == 2U && (psize == 0ULL || psize == 4ULL)) {
          if (fid == 0x0aULL)
            bcj = detail::BcjFilter::Arm64;
          else if (fid == 0x07ULL)
            bcj = detail::BcjFilter::Arm;
          else if (fid == 0x08ULL)
            bcj = detail::BcjFilter::ArmThumb;
          else if (fid == 0x04ULL)
            bcj = detail::BcjFilter::X86;
          else {
            success = false;
            break;
          }
          if (psize == 4ULL) {
            bcj_start = detail::read_u32_le(src + hpos);
            const bool bad_align =
                ((bcj == detail::BcjFilter::Arm64 || bcj == detail::BcjFilter::Arm) &&
                 (bcj_start & 3U) != 0U) ||
                (bcj == detail::BcjFilter::ArmThumb && (bcj_start & 1U) != 0U);
            if (bad_align) {
              success = false;
              break;
            }
          }
        } else {
          success = false;
          break;
        }
        hpos += static_cast<size_t>(psize);
      }
      if (!success || !saw_lzma2) {
        success = false;
        break;
      }
      while (hpos < hlimit) {
        if (src[hpos++] != 0x00U) {
          success = false;
          break;
        }
      }
      if (!success) break;

      pos += hdr_size;
      const size_t block_data_start = pos;
      const size_t block_out_start = out->size;
      dec->init_block();
      if (!detail::decode_lzma2_stream(*dec, dict_cap, src, src_len, &pos, *out)) {
        success = false;
        break;
      }
      const size_t block_out_len = out->size - block_out_start;
      if (bcj != detail::BcjFilter::None && block_out_len != 0U) {
        detail::apply_bcj(bcj, bcj_start, out->data + block_out_start, block_out_len);
      }

      const size_t unpadded = pos - block_data_start;
      if ((have_hdr_comp_sz && hdr_comp_sz != static_cast<uint64_t>(unpadded)) ||
          (have_hdr_uncomp_sz && hdr_uncomp_sz != static_cast<uint64_t>(block_out_len))) {
        success = false;
        break;
      }
      const size_t pad = (4U - (unpadded & 3U)) & 3U;
      if (pad > src_len - pos || check_len > src_len - pos - pad) {
        success = false;
        break;
      }
      for (size_t p = 0; p != pad; ++p) {
        if (src[pos + p] != 0x00U) {
          success = false;
          break;
        }
      }
      if (!success) break;
      pos += pad;
      if (check_type == 0x01U) {
        const uint32_t expected_crc = detail::read_u32_le(src + pos);
        const uint32_t actual_crc = detail::crc32_calc(out->data + block_out_start, block_out_len);
        if (expected_crc != actual_crc) {
          success = false;
          break;
        }
      } else if (check_type == 0x04U) {
        const uint64_t expected_crc = detail::read_u64_le(src + pos);
        const uint64_t actual_crc = detail::crc64_calc(out->data + block_out_start, block_out_len);
        if (expected_crc != actual_crc) {
          success = false;
          break;
        }
      } else if (check_type == 0x0aU) {
        uint8_t actual_sha[32]{};
        detail::sha256_calc(out->data + block_out_start, block_out_len, actual_sha);
        if (memcmp(actual_sha, src + pos, 32U) != 0) {
          success = false;
          break;
        }
      }
      pos += check_len;

      const IndexExpectation exp{static_cast<uint64_t>(hdr_size) + static_cast<uint64_t>(unpadded) +
                                     static_cast<uint64_t>(check_len),
                                 static_cast<uint64_t>(block_out_len)};
      if (!idx_expect_buf.reserve(idx_expect_buf.size + sizeof(exp))) {
        success = false;
        break;
      }
      memcpy(idx_expect_buf.data + idx_expect_buf.size, &exp, sizeof(exp));
      idx_expect_buf.size += sizeof(exp);
      ++block_count;
    }

    if (!success || !saw_index) {
      success = false;
      break;
    }

    size_t stream_pad = 0U;
    while (pos < src_len && src[pos] == 0x00U) {
      ++pos;
      ++stream_pad;
    }
    if ((stream_pad & 3U) != 0U) {
      success = false;
      break;
    }
  }

  if (!success || !saw_stream) {
    if (oom_out != nullptr) {
      *oom_out =
          scratch->dec_buf.last_alloc_oom || scratch->idx_buf.last_alloc_oom || out->last_alloc_oom;
    }
    out->reset();
    return false;
  }
  return out->data != nullptr && out->size != 0U;
}

bool decompress_xz(const uint8_t* src, size_t src_len, MappedBuffer* out) noexcept {
  XzScratchBuffers scratch{};
  return decompress_xz_preallocated(src, src_len, out, &scratch);
}

}  // namespace yukiihook::xz_minidec

#pragma GCC visibility pop

#endif  // YUKIIHOOK_ENABLE_DEBUGDATA_XZ
