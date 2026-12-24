// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/x64_elf_image.hpp"

#include <elf.h>

#include <type_traits>

#pragma GCC visibility push(hidden)

namespace yukiihook::elf_image {
namespace {
constexpr size_t kPhdrCount = 10U;
constexpr size_t kNote = 0x300U;
constexpr size_t kDynamic = 0x400U;
constexpr size_t kDynstr = 0x600U;
constexpr size_t kDynsym = 0x700U;
constexpr size_t kHash = 0x780U;
constexpr size_t kShstr = 0x900U;
constexpr size_t kShdr = 0x1000U;
constexpr size_t kSectionCount = 11U;
constexpr char kSectionNames[] =
    "\0.dynstr\0.dynsym\0.hash\0.dynamic\0.text\0.eh_frame_hdr\0.eh_frame\0.shstrtab\0"
    ".note.gnu.property\0.gcc_except_table\0";

static_assert(sizeof(Elf32_Ehdr) == 52U && sizeof(Elf32_Phdr) == 32U && sizeof(Elf32_Shdr) == 40U &&
              sizeof(Elf32_Sym) == 16U);
static_assert(sizeof(Elf64_Ehdr) == 64U && sizeof(Elf64_Phdr) == 56U && sizeof(Elf64_Shdr) == 64U &&
              sizeof(Elf64_Sym) == 24U);
static_assert(sizeof(Elf64_Ehdr) + kPhdrCount * sizeof(Elf64_Phdr) <= kNote);
static_assert(kShdr + kSectionCount * sizeof(Elf64_Shdr) <= kSegmentSize);

uint32_t get32(const uint8_t* bytes) noexcept {
  return uint32_t{bytes[0]} | (uint32_t{bytes[1]} << 8U) | (uint32_t{bytes[2]} << 16U) |
         (uint32_t{bytes[3]} << 24U);
}
void put(uint8_t* bytes, uint64_t value, size_t width) noexcept {
  for (size_t i = 0; i < width; ++i) bytes[i] = static_cast<uint8_t>(value >> (8U * i));
}
void copy(uint8_t* destination, const void* source, size_t size) noexcept {
  const auto* bytes = static_cast<const uint8_t*>(source);
  for (size_t i = 0; i < size; ++i) destination[i] = bytes[i];
}
bool overlaps(const void* a, size_t as, const void* b, size_t bs) noexcept {
  const uintptr_t ap = reinterpret_cast<uintptr_t>(a), bp = reinterpret_cast<uintptr_t>(b);
  if (as == 0U || bs == 0U) return false;
  if (ap > UINTPTR_MAX - as || bp > UINTPTR_MAX - bs) return true;
  return ap < bp + bs && bp < ap + as;
}
bool record_at(const Spec& spec, size_t position, bool cie) noexcept {
  size_t at = 0;
  while (at < spec.eh_frame_size) {
    if (spec.eh_frame_size - at < 4U) return false;
    const uint32_t length = get32(spec.eh_frame + at);
    if (length < 4U || length > spec.eh_frame_size - at - 4U) return false;
    if (at == position) return (get32(spec.eh_frame + at + 4U) == 0U) == cie;
    at += size_t{length} + 4U;
  }
  return false;
}
bool canonical_cie(const Spec& spec, size_t position, uint8_t* lsda_encoding,
                   size_t pointer_size) noexcept {
  if (!record_at(spec, position, true)) return false;
  const size_t end = position + 4U + get32(spec.eh_frame + position);
  size_t at = position + 8U;
  if (end - at < 2U) return false;
  if (spec.eh_frame[at] != 1U || spec.eh_frame[at + 1U] != 'z') return false;
  at += 2U;
  char augmentation[4]{};
  size_t count = 0;
  unsigned seen = 0;
  for (;;) {
    if (at >= end) return false;
    const uint8_t ch = spec.eh_frame[at++];
    if (ch == 0U) break;
    const unsigned bit = ch == 'P' ? 1U : ch == 'L' ? 2U : ch == 'R' ? 4U : ch == 'S' ? 8U : 0U;
    if (bit == 0U || (seen & bit) != 0U || count == sizeof(augmentation)) return false;
    seen |= bit;
    augmentation[count++] = static_cast<char>(ch);
  }
  if ((seen & 4U) == 0U || end - at < 4U) return false;
  if (spec.eh_frame[at] != 1U || spec.eh_frame[at + 1U] != (pointer_size == 8U ? 0x78U : 0x7cU) ||
      spec.eh_frame[at + 2U] != (pointer_size == 8U ? 16U : 8U))
    return false;
  const size_t payload = spec.eh_frame[at + 3U];
  at += 4U;
  if (payload > end - at) return false;
  const size_t payload_end = at + payload;
  uint8_t lsda = 0xffU;
  for (size_t i = 0; i < count; ++i) {
    if (augmentation[i] == 'S') continue;
    if (at >= payload_end) return false;
    const uint8_t encoding = spec.eh_frame[at++];
    if (augmentation[i] == 'R') {
      if (encoding != 0x1bU) return false;
    } else if (augmentation[i] == 'L') {
      if (encoding != 0U && encoding != 0x1bU) return false;
      lsda = encoding;
    } else {
      if (encoding != 0U) return false;
      if (augmentation[i] == 'P') {
        if (payload_end - at < pointer_size) return false;
        at += pointer_size;
      }
    }
  }
  if (at != payload_end) return false;
  *lsda_encoding = lsda;
  return true;
}
bool valid_cfi(const Spec& spec, size_t pointer_size) noexcept {
  uint64_t previous_end = 0;
  for (size_t i = 0; i < spec.fde_count; ++i) {
    const FdeIndex& entry = spec.fdes[i];
    const uint64_t end = uint64_t{entry.code_offset} + entry.code_size;
    if (entry.code_size == 0U || end > spec.code_size ||
        (i != 0U && entry.code_offset < previous_end) || entry.fde_offset > spec.eh_frame_size ||
        spec.eh_frame_size - entry.fde_offset < 17U || !record_at(spec, entry.fde_offset, false))
      return false;
    const uint32_t cie_distance = get32(spec.eh_frame + entry.fde_offset + 4U);
    uint8_t lsda_encoding = 0xffU;
    if (cie_distance > uint64_t{entry.fde_offset} + 4U ||
        !canonical_cie(spec, entry.fde_offset + 4U - cie_distance, &lsda_encoding, pointer_size))
      return false;
    const size_t record_size = size_t{get32(spec.eh_frame + entry.fde_offset)} + 4U;
    const size_t augmentation_size = lsda_encoding == 0U      ? pointer_size
                                     : lsda_encoding == 0x1bU ? 4U
                                                              : 0U;
    const uint32_t expected_pc =
        static_cast<uint32_t>(uint64_t{kTextOffset} + entry.code_offset -
                              (eh_frame_offset(spec.fde_count) + entry.fde_offset + 8U));
    if (record_size < 17U + augmentation_size ||
        get32(spec.eh_frame + entry.fde_offset + 8U) != expected_pc ||
        get32(spec.eh_frame + entry.fde_offset + 12U) != entry.code_size ||
        spec.eh_frame[entry.fde_offset + 16U] != augmentation_size)
      return false;
    if (lsda_encoding == 0x1bU) {
      const uint32_t raw = get32(spec.eh_frame + entry.fde_offset + 17U);
      if (raw != 0U) {
        const int64_t displacement =
            raw <= INT32_MAX ? int64_t{raw} : int64_t{raw} - (int64_t{1} << 32U);
        const int64_t frame = static_cast<int64_t>(eh_frame_offset(spec.fde_count));
        const int64_t target = frame + entry.fde_offset + 17 + displacement;
        const int64_t language =
            static_cast<int64_t>(language_data_offset(spec.fde_count, spec.eh_frame_size));
        if (target < language || target >= language + static_cast<int64_t>(spec.language_data_size))
          return false;
      }
    }
    previous_end = end;
  }
  size_t at = 0;
  while (at < spec.eh_frame_size) {
    if (spec.eh_frame_size - at < 4U) return false;
    const uint32_t length = get32(spec.eh_frame + at);
    if (length == 0U) {
      for (; at < spec.eh_frame_size; ++at)
        if (spec.eh_frame[at] != 0U) return false;
      return true;
    }
    if (length < 4U || length > spec.eh_frame_size - at - 4U) return false;
    if (get32(spec.eh_frame + at + 4U) == 0U) {
      uint8_t lsda_encoding = 0xffU;
      if (!canonical_cie(spec, at, &lsda_encoding, pointer_size)) return false;
    } else {
      bool indexed = false;
      for (size_t i = 0; i < spec.fde_count; ++i)
        indexed = indexed || spec.fdes[i].fde_offset == at;
      if (!indexed) return false;
    }
    at += size_t{length} + 4U;
  }
  return false;
}
uint32_t section_name(const char* name) noexcept {
  for (size_t at = 1U; at < sizeof(kSectionNames);) {
    size_t i = 0;
    while (name[i] != '\0' && kSectionNames[at + i] == name[i]) ++i;
    if (name[i] == '\0' && kSectionNames[at + i] == '\0') return static_cast<uint32_t>(at);
    while (at < sizeof(kSectionNames) && kSectionNames[at] != '\0') ++at;
    ++at;
  }
  return 0;
}
template <bool Wide>
void program(uint8_t* output, size_t index, uint32_t type, uint32_t flags, uint64_t base,
             size_t offset, size_t size, size_t alignment) noexcept {
  using Header = std::conditional_t<Wide, Elf64_Ehdr, Elf32_Ehdr>;
  using Program = std::conditional_t<Wide, Elf64_Phdr, Elf32_Phdr>;
  constexpr size_t width = Wide ? 8U : 4U;
  auto* p = output + sizeof(Header) + index * sizeof(Program);
  put(p + offsetof(Program, p_type), type, 4);
  put(p + offsetof(Program, p_flags), flags, 4);
  put(p + offsetof(Program, p_offset), offset, width);
  put(p + offsetof(Program, p_vaddr), base + offset, width);
  put(p + offsetof(Program, p_paddr), base + offset, width);
  put(p + offsetof(Program, p_filesz), size, width);
  put(p + offsetof(Program, p_memsz), size, width);
  put(p + offsetof(Program, p_align), alignment, width);
}
template <bool Wide>
void section(uint8_t* output, size_t index, const char* name, uint32_t type, uint64_t flags,
             uint64_t base, size_t offset, size_t size, uint32_t link, uint32_t info,
             size_t alignment, size_t entry_size = 0) noexcept {
  using Section = std::conditional_t<Wide, Elf64_Shdr, Elf32_Shdr>;
  constexpr size_t width = Wide ? 8U : 4U;
  auto* p = output + kShdr + index * sizeof(Section);
  put(p + offsetof(Section, sh_name), section_name(name), 4);
  put(p + offsetof(Section, sh_type), type, 4);
  put(p + offsetof(Section, sh_flags), flags, width);
  put(p + offsetof(Section, sh_addr), (flags & SHF_ALLOC) != 0U ? base + offset : 0U, width);
  put(p + offsetof(Section, sh_offset), offset, width);
  put(p + offsetof(Section, sh_size), size, width);
  put(p + offsetof(Section, sh_link), link, 4);
  put(p + offsetof(Section, sh_info), info, 4);
  put(p + offsetof(Section, sh_addralign), alignment, width);
  put(p + offsetof(Section, sh_entsize), entry_size, width);
}
}  // namespace

template <bool Wide>
Error build_image(const Spec& input, uint8_t* output, size_t capacity,
                  size_t* output_size) noexcept {
  using Header = std::conditional_t<Wide, Elf64_Ehdr, Elf32_Ehdr>;
  using Program = std::conditional_t<Wide, Elf64_Phdr, Elf32_Phdr>;
  using Section = std::conditional_t<Wide, Elf64_Shdr, Elf32_Shdr>;
  using Symbol = std::conditional_t<Wide, Elf64_Sym, Elf32_Sym>;
  using Dynamic = std::conditional_t<Wide, Elf64_Dyn, Elf32_Dyn>;
  constexpr size_t width = Wide ? 8U : 4U;
  constexpr size_t note_size = Wide ? 32U : 28U;
  constexpr uint64_t address_max = Wide ? UINT64_MAX : UINT32_MAX;
  const Spec spec = input;
  if (output == nullptr || output_size == nullptr || spec.code == nullptr ||
      spec.eh_frame == nullptr || spec.fdes == nullptr || spec.soname == nullptr ||
      (spec.language_data_size != 0U && spec.language_data == nullptr))
    return Error::kNullPointer;
  if (capacity < kImageSize) return Error::kCapacity;
  if (spec.code_size == 0U || spec.code_size > kSegmentSize || spec.fde_count == 0U ||
      spec.fde_count > kMaxFdes || spec.soname_size == 0U || spec.soname_size > 127U ||
      spec.entry_offset > spec.code_size || spec.code_size - spec.entry_offset < 4U ||
      spec.preferred_address > address_max - kMappedSize ||
      (spec.preferred_address & (kSegmentSize - 1U)) != 0U || (spec.cet_features & ~3U) != 0U)
    return Error::kInvalidArgument;
  const size_t cfi_offset = eh_frame_offset(spec.fde_count);
  if (spec.eh_frame_size == 0U || spec.eh_frame_size > kMappedSize - cfi_offset)
    return Error::kCapacity;
  const size_t language_offset = language_data_offset(spec.fde_count, spec.eh_frame_size);
  if (spec.language_data_size > kMappedSize - language_offset) return Error::kCapacity;
  for (size_t i = 0; i < spec.soname_size; ++i) {
    const char ch = spec.soname[i];
    if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
          ch == '_' || ch == '-' || ch == '.'))
      return Error::kInvalidArgument;
  }
  constexpr uint8_t endbr[] = {0xf3, 0x0f, 0x1e, Wide ? uint8_t{0xfa} : uint8_t{0xfb}};
  for (size_t i = 0; i < sizeof(endbr); ++i)
    if (spec.code[spec.entry_offset + i] != endbr[i]) return Error::kInvalidArgument;
  if (spec.fdes[0].code_offset != spec.entry_offset || !valid_cfi(spec, width))
    return Error::kInvalidCfi;
  if (overlaps(output, kImageSize, &input, sizeof(input)) ||
      overlaps(output, kImageSize, output_size, sizeof(*output_size)) ||
      overlaps(output, kImageSize, spec.code, spec.code_size) ||
      overlaps(output, kImageSize, spec.eh_frame, spec.eh_frame_size) ||
      overlaps(output, kImageSize, spec.language_data, spec.language_data_size) ||
      overlaps(output, kImageSize, spec.fdes, spec.fde_count * sizeof(FdeIndex)) ||
      overlaps(output, kImageSize, spec.soname, spec.soname_size) ||
      overlaps(output_size, sizeof(*output_size), &input, sizeof(input)) ||
      overlaps(output_size, sizeof(*output_size), spec.code, spec.code_size) ||
      overlaps(output_size, sizeof(*output_size), spec.eh_frame, spec.eh_frame_size) ||
      overlaps(output_size, sizeof(*output_size), spec.language_data, spec.language_data_size) ||
      overlaps(output_size, sizeof(*output_size), spec.fdes, spec.fde_count * sizeof(FdeIndex)) ||
      overlaps(output_size, sizeof(*output_size), spec.soname, spec.soname_size))
    return Error::kInvalidArgument;

  for (size_t i = 0; i < kImageSize; ++i) output[i] = 0;
  output[EI_MAG0] = ELFMAG0;
  output[EI_MAG1] = ELFMAG1;
  output[EI_MAG2] = ELFMAG2;
  output[EI_MAG3] = ELFMAG3;
  output[EI_CLASS] = Wide ? ELFCLASS64 : ELFCLASS32;
  output[EI_DATA] = ELFDATA2LSB;
  output[EI_VERSION] = EV_CURRENT;
  put(output + offsetof(Header, e_type), ET_DYN, 2);
  put(output + offsetof(Header, e_machine), Wide ? EM_X86_64 : EM_386, 2);
  put(output + offsetof(Header, e_version), EV_CURRENT, 4);
  put(output + offsetof(Header, e_phoff), sizeof(Header), width);
  put(output + offsetof(Header, e_shoff), kShdr, width);
  put(output + offsetof(Header, e_ehsize), sizeof(Header), 2);
  put(output + offsetof(Header, e_phentsize), sizeof(Program), 2);
  put(output + offsetof(Header, e_phnum), kPhdrCount, 2);
  put(output + offsetof(Header, e_shentsize), sizeof(Section), 2);
  put(output + offsetof(Header, e_shnum), kSectionCount, 2);
  put(output + offsetof(Header, e_shstrndx), 8, 2);
  const uint64_t base = spec.preferred_address;
  const size_t hdr_size = 12U + spec.fde_count * 8U;
  program<Wide>(output, 0, PT_PHDR, PF_R, base, sizeof(Header), kPhdrCount * sizeof(Program),
                width);
  program<Wide>(output, 1, PT_LOAD, PF_R | PF_W, base, 0, kSegmentSize, kSegmentSize);
  program<Wide>(output, 2, PT_LOAD, PF_R | PF_X, base, kTextOffset, kSegmentSize, kSegmentSize);
  program<Wide>(output, 3, PT_LOAD, PF_R, base, kUnwindOffset, kSegmentSize, kSegmentSize);
  program<Wide>(output, 4, PT_DYNAMIC, PF_R | PF_W, base, kDynamic, 9U * sizeof(Dynamic), width);
  program<Wide>(output, 5, PT_GNU_EH_FRAME, PF_R, base, kUnwindOffset, hdr_size, 4);
  program<Wide>(output, 6, PT_GNU_RELRO, PF_R, base, 0, kSegmentSize, 1);
  program<Wide>(output, 7, PT_GNU_STACK, PF_R | PF_W, 0, 0, 0, 16);
  program<Wide>(output, 8, PT_NOTE, PF_R, base, kNote, note_size, width);
  program<Wide>(output, 9, 0x6474e553U, PF_R, base, kNote, note_size, width);  // PT_GNU_PROPERTY.
  put(output + kNote, 4, 4);
  put(output + kNote + 4U, note_size - 16U, 4);
  put(output + kNote + 8U, 5, 4);  // NT_GNU_PROPERTY_TYPE_0.
  copy(output + kNote + 12U, "GNU", 4);
  put(output + kNote + 16U, 0xc0000002U, 4);  // GNU_PROPERTY_X86_FEATURE_1_AND.
  put(output + kNote + 20U, 4, 4);
  put(output + kNote + 24U, spec.cet_features, 4);
  const size_t soname_index = sizeof(kEntrySymbol) + 1U;
  const size_t dynstr_size = soname_index + spec.soname_size + 1U;
  copy(output + kDynstr + 1U, kEntrySymbol, sizeof(kEntrySymbol));
  copy(output + kDynstr + soname_index, spec.soname, spec.soname_size);
  auto* symbol = output + kDynsym + sizeof(Symbol);
  put(symbol + offsetof(Symbol, st_name), 1, 4);
  symbol[offsetof(Symbol, st_info)] = ELF64_ST_INFO(STB_GLOBAL, STT_FUNC);
  put(symbol + offsetof(Symbol, st_shndx), 5, 2);
  put(symbol + offsetof(Symbol, st_value), base + kTextOffset + spec.entry_offset, width);
  put(symbol + offsetof(Symbol, st_size), spec.fdes[0].code_size, width);
  put(output + kHash, 1, 4);
  put(output + kHash + 4U, 2, 4);
  put(output + kHash + 8U, 1, 4);
  const uint64_t tags[][2] = {
      {DT_STRTAB, base + kDynstr}, {DT_STRSZ, dynstr_size}, {DT_SYMTAB, base + kDynsym},
      {DT_SYMENT, sizeof(Symbol)}, {DT_HASH, base + kHash}, {DT_SONAME, soname_index},
      {DT_FLAGS, DF_BIND_NOW},     {DT_FLAGS_1, DF_1_NOW},  {DT_NULL, 0}};
  for (size_t i = 0; i < 9U; ++i) {
    put(output + kDynamic + i * sizeof(Dynamic), tags[i][0], width);
    put(output + kDynamic + i * sizeof(Dynamic) + width, tags[i][1], width);
  }
  copy(output + kTextOffset, spec.code, spec.code_size);
  copy(output + cfi_offset, spec.eh_frame, spec.eh_frame_size);
  copy(output + language_offset, spec.language_data, spec.language_data_size);
  auto* hdr = output + kUnwindOffset;
  hdr[0] = 1;
  hdr[1] = 0x1b;  // DW_EH_PE_pcrel | DW_EH_PE_sdata4.
  hdr[2] = 0x03;  // DW_EH_PE_udata4.
  hdr[3] = 0x3b;  // DW_EH_PE_datarel | DW_EH_PE_sdata4.
  put(hdr + 4U, cfi_offset - (kUnwindOffset + 4U), 4);
  put(hdr + 8U, spec.fde_count, 4);
  for (size_t i = 0; i < spec.fde_count; ++i) {
    put(hdr + 12U + i * 8U, uint64_t{kTextOffset} + spec.fdes[i].code_offset - kUnwindOffset, 4);
    put(hdr + 16U + i * 8U, cfi_offset + spec.fdes[i].fde_offset - kUnwindOffset, 4);
  }
  copy(output + kShstr, kSectionNames, sizeof(kSectionNames));
  section<Wide>(output, 1, ".dynstr", SHT_STRTAB, SHF_ALLOC, base, kDynstr, dynstr_size, 0, 0, 1);
  section<Wide>(output, 2, ".dynsym", SHT_DYNSYM, SHF_ALLOC, base, kDynsym, 2U * sizeof(Symbol), 1,
                1, width, sizeof(Symbol));
  section<Wide>(output, 3, ".hash", SHT_HASH, SHF_ALLOC, base, kHash, 20, 2, 0, 4, 4);
  section<Wide>(output, 4, ".dynamic", SHT_DYNAMIC, SHF_ALLOC | SHF_WRITE, base, kDynamic,
                9U * sizeof(Dynamic), 1, 0, width, sizeof(Dynamic));
  section<Wide>(output, 5, ".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, base, kTextOffset,
                spec.code_size, 0, 0, 16);
  section<Wide>(output, 6, ".eh_frame_hdr", SHT_PROGBITS, SHF_ALLOC, base, kUnwindOffset, hdr_size,
                0, 0, 4);
  section<Wide>(output, 7, ".eh_frame", SHT_PROGBITS, SHF_ALLOC, base, cfi_offset,
                spec.eh_frame_size, 0, 0, width);
  section<Wide>(output, 8, ".shstrtab", SHT_STRTAB, 0, base, kShstr, sizeof(kSectionNames), 0, 0,
                1);
  section<Wide>(output, 9, ".note.gnu.property", SHT_NOTE, SHF_ALLOC, base, kNote, note_size, 0, 0,
                width);
  section<Wide>(output, 10, ".gcc_except_table", SHT_PROGBITS, SHF_ALLOC, base, language_offset,
                spec.language_data_size, 0, 0, width);
  *output_size = kImageSize;
  return Error::kNone;
}
Error build_x64(const Spec& spec, uint8_t* output, size_t capacity, size_t* output_size) noexcept {
  return build_image<true>(spec, output, capacity, output_size);
}

Error build_x86(const Spec& spec, uint8_t* output, size_t capacity, size_t* output_size) noexcept {
  return build_image<false>(spec, output, capacity, output_size);
}
}  // namespace yukiihook::elf_image

#pragma GCC visibility pop
