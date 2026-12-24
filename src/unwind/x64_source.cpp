// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/x64_source.hpp"

#include "internal/symbol_hook.hpp"
#include "internal/system_phdr.hpp"

#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))

#include <dlfcn.h>
#include <link.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unwind.h>

#include <cstddef>
#include <cstring>
#include <new>

#include "internal/pool.hpp"
#include "internal/raw_sys.hpp"
#include "internal/sig_guard.hpp"

// Link-time identity includes a non-exported static C++ runtime in this module.
extern "C" _Unwind_Reason_Code yukiihook_linked_gxx_personality(
    int, _Unwind_Action, _Unwind_Exception_Class, _Unwind_Exception*,
    _Unwind_Context*) asm("__gxx_personality_v0") __attribute__((weak, visibility("default")));

#pragma GCC visibility push(hidden)

namespace yukiihook::x64_source {
namespace {
namespace bt = backtracer::detail;
namespace bounds = bounds_detail;
using Range = bounds::VmaRange;
constexpr size_t kPhdrCapacity = 64U;
constexpr size_t kWitnessCapacity = 8U;

struct Witness {
  char name[256]{};
  uintptr_t address = 0U;
};
struct Image {
  const ElfW(Phdr) * live_phdr = nullptr;
  ElfW(Phdr) phdrs[kPhdrCapacity] {};
  size_t phnum = 0U;
  uintptr_t bias = 0U;
  uintptr_t base = 0U;
  uintptr_t dynamic = 0U;
  size_t dynamic_size = 0U;
  uintptr_t unwind = 0U;
  Range readable[kPhdrCapacity]{};
  size_t readable_count = 0U;
  char name[1024]{};
  char soname[256]{};
  Witness witnesses[kWitnessCapacity]{};
  size_t witness_count = 0U;
  bool main = false;
};

// Loader snapshots are too large for a small pthread stack. Storage is acquired
// on the management path before entering any iterator callback. The bounded
// recursive main-handle verification uses at most three simultaneous images.
struct Workspace {
  static constexpr size_t kImages = 4U;
  Image images[kImages]{};
  bool busy[kImages]{};
};
class WorkMapping {
 public:
  WorkMapping() noexcept {
    mapping_ = ::mmap(nullptr, sizeof(Workspace), PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping_ != MAP_FAILED) workspace_ = ::new (mapping_) Workspace;
  }
  WorkMapping(const WorkMapping&) = delete;
  WorkMapping& operator=(const WorkMapping&) = delete;
  ~WorkMapping() {
    if (workspace_ != nullptr) {
      workspace_->~Workspace();
      (void)::munmap(mapping_, sizeof(Workspace));
    }
  }
  [[nodiscard]] Workspace* get() const noexcept { return workspace_; }

 private:
  void* mapping_ = MAP_FAILED;
  Workspace* workspace_ = nullptr;
};
class WorkImage {
 public:
  explicit WorkImage(Workspace& work) noexcept : work_(work) {
    for (size_t i = 0U; i < Workspace::kImages; ++i) {
      if (work.busy[i]) continue;
      work.busy[i] = true;
      work.images[i].~Image();
      (void)::new (&work.images[i]) Image;
      index_ = i;
      break;
    }
  }
  WorkImage(const WorkImage&) = delete;
  WorkImage& operator=(const WorkImage&) = delete;
  ~WorkImage() {
    if (index_ != Workspace::kImages) work_.busy[index_] = false;
  }
  [[nodiscard]] Image* get() const noexcept {
    return index_ == Workspace::kImages ? nullptr : &work_.images[index_];
  }

 private:
  Workspace& work_;
  size_t index_ = Workspace::kImages;
};
struct PinnedImage {
  uintptr_t base = 0U;
  uintptr_t unwind = 0U;
  bool main = false;
};

bool address_in_image(const Image& image, uintptr_t pc, uint32_t flags) noexcept {
  for (size_t i = 0U; i < image.phnum; ++i) {
    const auto& p = image.phdrs[i];
    if (p.p_type != PT_LOAD || (p.p_flags & flags) != flags ||
        p.p_vaddr > UINTPTR_MAX - image.bias || p.p_memsz > UINTPTR_MAX - image.bias - p.p_vaddr)
      continue;
    const uintptr_t begin = image.bias + p.p_vaddr;
    if (pc >= begin && pc - begin < p.p_memsz) return true;
  }
  return false;
}

// The caller has validated the complete DT_STRTAB range before this copy.
void capture_soname(Image& image, uintptr_t strings, size_t strings_size,
                    size_t soname_index) noexcept {
  if (soname_index >= strings_size) return;
  const auto* name = reinterpret_cast<const char*>(strings + soname_index);
  const size_t available = strings_size - soname_index;
  size_t length = 0U;
  bool has_slash = false;
  while (length < available && length < sizeof(image.soname) && name[length] != '\0') {
    if (name[length] == '/') has_slash = true;
    ++length;
  }
  if (length == 0U || length == available || length == sizeof(image.soname) || has_slash) return;
  std::memcpy(image.soname, name, length + 1U);
}

struct ParsedDynamicTable {
  const ElfW(Dyn) * dyn = nullptr;
  size_t dyn_count = 0U;
  uintptr_t symbols = 0U;
  uintptr_t strings = 0U;
  size_t strings_size = 0U;
  uintptr_t hash = 0U;
  uintptr_t gnu_hash = 0U;
  uintptr_t versym = 0U;
  size_t entry_size = 0U;
  size_t soname_index = 0U;
  bool have_soname = false;
  bool duplicate_soname_metadata = false;
  bool valid = false;
};

[[nodiscard]] ParsedDynamicTable parse_dynamic_table(uintptr_t dynamic, size_t dynamic_size,
                                                     const Range* readable, size_t readable_count,
                                                     uintptr_t bias, const ElfW(Phdr) * phdrs,
                                                     size_t phnum) noexcept {
  ParsedDynamicTable out{};
  if (dynamic == 0U || dynamic_size == 0U || dynamic_size > 65536U ||
      !bounds::ptr_in_vmas(readable, readable_count, dynamic, dynamic_size))
    return out;
  const auto* dyn = reinterpret_cast<const ElfW(Dyn)*>(dynamic);
  const size_t count = dynamic_size / sizeof(*dyn);
  uintptr_t raw_symbols = 0U, raw_strings = 0U, raw_hash = 0U, raw_gnu_hash = 0U, raw_versym = 0U;
  size_t strings_size = 0U, entry_size = 0U, soname_index = 0U;
  bool have_strings = false, have_strings_size = false, have_soname = false;
  bool duplicate_soname_metadata = false;
  bool terminated = false;
  for (size_t i = 0U; i < count; ++i) {
    const uintptr_t value = dyn[i].d_un.d_ptr;
    switch (dyn[i].d_tag) {
      case DT_NULL:
        terminated = true;
        break;
      case DT_SYMTAB:
        raw_symbols = value;
        break;
      case DT_STRTAB:
        duplicate_soname_metadata = duplicate_soname_metadata || have_strings;
        have_strings = true;
        raw_strings = value;
        break;
      case DT_HASH:
        raw_hash = value;
        break;
      case DT_GNU_HASH:
        raw_gnu_hash = value;
        break;
#ifdef DT_VERSYM
      case DT_VERSYM:
#else
      case 0x6ffffff0:
#endif
        raw_versym = value;
        break;
      case DT_STRSZ:
        duplicate_soname_metadata = duplicate_soname_metadata || have_strings_size;
        have_strings_size = true;
        strings_size = value;
        break;
      case DT_SONAME:
        duplicate_soname_metadata = duplicate_soname_metadata || have_soname;
        have_soname = true;
        soname_index = static_cast<size_t>(dyn[i].d_un.d_val);
        break;
      case DT_SYMENT:
        entry_size = value;
        break;
      default:
        break;
    }
    if (terminated) break;
  }
  if (!terminated || strings_size == 0U) return out;
  const bool relocated =
      bounds::are_dyn_ptrs_relocated(readable, readable_count, bias, phdrs, phnum, raw_symbols,
                                     raw_strings, raw_hash, raw_gnu_hash);
  auto relocate = [&](uintptr_t value) noexcept {
    if (value == 0U || (!relocated && value > UINTPTR_MAX - bias)) return uintptr_t{0U};
    return relocated ? value : bias + value;
  };
  const uintptr_t strings = relocate(raw_strings);
  if (!bounds::ptr_in_vmas(readable, readable_count, strings, strings_size)) return out;
  out.dyn = dyn;
  out.dyn_count = count;
  out.symbols = relocate(raw_symbols);
  out.strings = strings;
  out.strings_size = strings_size;
  out.hash = relocate(raw_hash);
  out.gnu_hash = relocate(raw_gnu_hash);
  out.versym = relocate(raw_versym);
  out.entry_size = entry_size;
  out.soname_index = soname_index;
  out.have_soname = have_soname;
  out.duplicate_soname_metadata = duplicate_soname_metadata;
  out.valid = true;
  return out;
}

// This runs under the real iterator's loader protection, before the handle is
// acquired. Only fixed local storage is used; no loader or allocator is called.
void find_witnesses(Image& image) noexcept {
  if (image.main) return;
  const ParsedDynamicTable dt =
      parse_dynamic_table(image.dynamic, image.dynamic_size, image.readable, image.readable_count,
                          image.bias, image.phdrs, image.phnum);
  if (!dt.valid || dt.entry_size != sizeof(ElfW(Sym))) return;
  const uintptr_t symbols = dt.symbols;
  const uintptr_t strings = dt.strings;
  const size_t strings_size = dt.strings_size;
  const uintptr_t hash = dt.hash;
  const uintptr_t gnu_hash = dt.gnu_hash;
  const uintptr_t versym = dt.versym;
  if (dt.have_soname && !dt.duplicate_soname_metadata)
    capture_soname(image, strings, strings_size, dt.soname_index);
  size_t symbol_count = 0U;
  if (hash != 0U && bounds::ptr_in_vmas(image.readable, image.readable_count, hash, 8U)) {
    uint32_t words[2]{};
    std::memcpy(words, reinterpret_cast<const void*>(hash), sizeof(words));
    if (words[0] != 0U && words[1] != 0U && words[0] <= 262144U && words[1] <= 524288U &&
        bounds::ptr_in_vmas(image.readable, image.readable_count, hash,
                            8U + (size_t{words[0]} + words[1]) * 4U))
      symbol_count = words[1];
  }
  if (symbol_count == 0U && gnu_hash != 0U)
    symbol_count = bounds::gnu_hash_sym_count(image.readable, image.readable_count, gnu_hash);
  if (symbol_count == 0U || symbol_count > 524288U ||
      !bounds::ptr_in_vmas(image.readable, image.readable_count, symbols,
                           symbol_count * sizeof(ElfW(Sym))))
    return;
  const bool have_versym =
      versym != 0U && bounds::ptr_in_vmas(image.readable, image.readable_count, versym,
                                          symbol_count * sizeof(uint16_t));
  for (size_t i = 1U; i < symbol_count && image.witness_count < kWitnessCapacity; ++i) {
    if (have_versym) {
      uint16_t ver = 0U;
      std::memcpy(&ver, reinterpret_cast<const void*>(versym + i * sizeof(ver)), sizeof(ver));
      if (ver == 0U || (ver & 0x8000U) != 0U) continue;
    }
    ElfW(Sym) symbol{};
    std::memcpy(&symbol, reinterpret_cast<const void*>(symbols + i * sizeof(symbol)),
                sizeof(symbol));
    const auto binding = ELF64_ST_BIND(symbol.st_info);
    const auto type = ELF64_ST_TYPE(symbol.st_info);
    const auto visibility = symbol.st_other & 0x03U;
    if ((binding != STB_GLOBAL && binding != STB_WEAK) ||
        (type != STT_FUNC && type != STT_OBJECT && type != STT_NOTYPE) ||
        (visibility != STV_DEFAULT && visibility != STV_PROTECTED) ||
        symbol.st_shndx == SHN_UNDEF || symbol.st_shndx == SHN_ABS || symbol.st_value == 0U ||
        symbol.st_value > UINTPTR_MAX - image.bias || symbol.st_name >= strings_size)
      continue;
    const uintptr_t address = image.bias + symbol.st_value;
    if (!address_in_image(image, address, type == STT_FUNC ? PF_X : PF_R)) continue;
    const char* name = reinterpret_cast<const char*>(strings + symbol.st_name);
    const size_t available = strings_size - symbol.st_name;
    size_t length = 0U;
    while (length < available && length < sizeof(Witness::name) && name[length] != '\0') ++length;
    if (length == 0U || length == available || length == sizeof(Witness::name)) continue;
    auto& witness = image.witnesses[image.witness_count++];
    std::memcpy(witness.name, name, length + 1U);
    witness.address = address;
  }
}

struct Scan {
  uintptr_t pc;
  uintptr_t main_phdr;
  unsigned long main_phnum;
  Image* image;
  Error error = Error::kNoImage;
};

int capture(dl_phdr_info* info, size_t, void* opaque) noexcept {
  auto& scan = *static_cast<Scan*>(opaque);
  if (info == nullptr || info->dlpi_phdr == nullptr || info->dlpi_phnum == 0U ||
      info->dlpi_phnum > kPhdrCapacity)
    return 0;
  bool hit = false;
  for (size_t i = 0U; i < info->dlpi_phnum; ++i) {
    const auto& p = info->dlpi_phdr[i];
    if (p.p_type != PT_LOAD || p.p_vaddr > UINTPTR_MAX - info->dlpi_addr ||
        p.p_memsz > UINTPTR_MAX - info->dlpi_addr - p.p_vaddr)
      continue;
    const uintptr_t begin = info->dlpi_addr + p.p_vaddr;
    if (scan.pc >= begin && scan.pc - begin < p.p_memsz) hit = true;
  }
  if (!hit) return 0;
  auto& image = *scan.image;
  image.live_phdr = info->dlpi_phdr;
  image.phnum = info->dlpi_phnum;
  image.bias = info->dlpi_addr;
  image.main = scan.main_phdr != 0U && scan.main_phnum != 0U &&
               reinterpret_cast<uintptr_t>(info->dlpi_phdr) == scan.main_phdr &&
               info->dlpi_phnum == scan.main_phnum;
  std::memcpy(image.phdrs, info->dlpi_phdr, image.phnum * sizeof(ElfW(Phdr)));
  for (size_t i = 0U; i < image.phnum; ++i) {
    const auto& p = image.phdrs[i];
    if (p.p_vaddr > UINTPTR_MAX - image.bias || p.p_memsz > UINTPTR_MAX - image.bias - p.p_vaddr) {
      scan.error = Error::kInvalidMetadata;
      return 1;
    }
    const uintptr_t begin = image.bias + p.p_vaddr;
    if (p.p_type == PT_LOAD) {
      if (p.p_offset == 0U) image.base = begin;
      if ((p.p_flags & PF_R) != 0U && p.p_memsz != 0U)
        image.readable[image.readable_count++] = {begin, begin + p.p_memsz};
    } else if (p.p_type == PT_GNU_EH_FRAME) {
      if (image.unwind != 0U || p.p_memsz < 4U) {
        scan.error = Error::kInvalidMetadata;
        return 1;
      }
      image.unwind = begin;
    } else if (p.p_type == PT_DYNAMIC) {
      image.dynamic = begin;
      image.dynamic_size = p.p_memsz;
    }
  }
  if (image.base == 0U || image.readable_count == 0U) {
    scan.error = Error::kInvalidMetadata;
    return 1;
  }
  const char* name = info->dlpi_name;
  size_t length = 0U;
  if (name != nullptr) {
    while (length < sizeof(image.name) && name[length] != '\0') ++length;
    if (length == sizeof(image.name)) {
      scan.error = Error::kCapacity;
      return 1;
    }
    std::memcpy(image.name, name, length + 1U);
  }
  find_witnesses(image);
  scan.error = Error::kNone;
  return 1;
}

Error find_image(uintptr_t address, Image& image) noexcept {
  Dl_info known{};
  const bool loader_knows = ::dladdr(reinterpret_cast<void*>(address), &known) != 0;
  Scan scan{address, static_cast<uintptr_t>(::getauxval(AT_PHDR)), ::getauxval(AT_PHNUM), &image};
  (void)system_phdr::iterate(capture, &scan);
  if (scan.error == Error::kNoImage && loader_knows) return Error::kModuleUnavailable;
  return scan.error;
}

bool same(const Image& a, const Image& b) noexcept {
  if (a.live_phdr != b.live_phdr || a.phnum != b.phnum || a.bias != b.bias || a.base != b.base ||
      a.unwind != b.unwind || a.dynamic != b.dynamic || a.main != b.main)
    return false;
#if defined(__ANDROID__)
  if (std::memcmp(a.soname, b.soname, sizeof(a.soname)) != 0) return false;
#endif
  for (size_t i = 0U; i < a.phnum; ++i) {
    const auto& x = a.phdrs[i];
    const auto& y = b.phdrs[i];
    if (x.p_type != y.p_type || x.p_flags != y.p_flags || x.p_offset != y.p_offset ||
        x.p_vaddr != y.p_vaddr || x.p_filesz != y.p_filesz || x.p_memsz != y.p_memsz ||
        x.p_align != y.p_align)
      return false;
  }
  return true;
}

#if defined(__GLIBC__)
bool matches_link_map(void* handle, uintptr_t bias, uintptr_t dynamic) noexcept {
  link_map* map = nullptr;
  return ::dlinfo(handle, RTLD_DI_LINKMAP, reinterpret_cast<void*>(&map)) == 0 && map != nullptr &&
         map->l_addr == bias && reinterpret_cast<uintptr_t>(map->l_ld) == dynamic;
}
#endif

bool proves_handle(void* handle, const Image& image, [[maybe_unused]] void* main_handle) noexcept {
  if (image.main) return true;  // dlopen(NULL) names the auxv-identified main image.
#if defined(__GLIBC__)
  return matches_link_map(handle, image.bias, image.dynamic);
#else
  // API23 has no public dlinfo. A non-main handle's lookup is restricted to
  // itself and its dependencies; an exact source-owned witness proves a pin.
  if (main_handle == nullptr || main_handle == handle) return false;
  for (size_t i = 0U; i < image.witness_count; ++i)
    if (reinterpret_cast<uintptr_t>(::dlsym(handle, image.witnesses[i].name)) ==
        image.witnesses[i].address)
      return true;
  return false;
#endif
}

Error pin(Workspace& work, Lease& lease, uintptr_t address, bool executable,
          PinnedImage* captured = nullptr) noexcept {
  WorkImage first(work);
  if (first.get() == nullptr) return Error::kCapacity;
  Image& image = *first.get();
  const Error found = find_image(address, image);
  if (found != Error::kNone) return found;
  if (!address_in_image(image, address, executable ? PF_X : PF_R))
    return Error::kUnsupportedReference;
  for (size_t i = 0U; i < lease.module_count; ++i) {
    if (lease.module_bases[i] == image.base) {
      if (captured != nullptr) *captured = {image.base, image.unwind, image.main};
      return Error::kNone;
    }
  }
  void* main_handle = nullptr;
#if !defined(__GLIBC__)
  if (!image.main) {
    PinnedImage main_image;
    const uintptr_t main_phdr = static_cast<uintptr_t>(::getauxval(AT_PHDR));
    if (main_phdr == 0U) return Error::kIdentityUnavailable;
    const Error main_pinned = pin(work, lease, main_phdr, false, &main_image);
    if (main_pinned != Error::kNone) return main_pinned;
    if (!main_image.main) return Error::kIdentityUnavailable;
    for (size_t i = 0U; i < lease.module_count; ++i)
      if (lease.module_bases[i] == main_image.base) main_handle = lease.handles[i];
  }
#endif
  if (lease.module_count == kModuleCapacity ||
      image.readable_count > kRangeCapacity - lease.range_count)
    return Error::kCapacity;
  auto open_existing = [&](const char* name) noexcept {
    // During PRE_INIT, Bionic's NOLOAD path can reenter this same image's
    // constructors. The monitor defers only this internal pin's recursive
    // constructor invocation to the already active outer initialization.
    void* token = detail::symbol_native_pin_begin(address);
    void* handle = ::dlopen(name, RTLD_NOLOAD | RTLD_NOW | RTLD_LOCAL);
    detail::symbol_native_pin_end(token);
    return handle;
  };
  void* handle = image.main              ? ::dlopen(nullptr, RTLD_NOW | RTLD_LOCAL)
                 : image.name[0] != '\0' ? open_existing(image.name)
                                         : nullptr;
#if defined(__ANDROID__)
  if (handle == nullptr && !image.main && image.soname[0] != '\0' &&
      std::strcmp(image.name, image.soname) != 0)
    handle = open_existing(image.soname);
#endif
  if (handle == nullptr) return Error::kModuleUnavailable;
  // Record ownership before any subsequent failure. release can then retain a
  // failed dlclose rather than losing a live loader reference.
  lease.handles[lease.module_count] = handle;
  lease.module_bases[lease.module_count++] = image.base;
  if (!proves_handle(handle, image, main_handle)) return Error::kIdentityUnavailable;
  WorkImage second(work);
  if (second.get() == nullptr) return Error::kCapacity;
  const Error rescanned = find_image(address, *second.get());
  if (rescanned != Error::kNone || !same(image, *second.get())) return Error::kIdentityUnavailable;
  for (size_t i = 0U; i < image.readable_count; ++i)
    lease.ranges[lease.range_count++] = image.readable[i];
  lease.source.ranges = lease.ranges;
  lease.source.range_count = lease.range_count;
  lease.source.lease_identity = &lease;
  if (captured != nullptr) *captured = {image.base, image.unwind, image.main};
  return Error::kNone;
}

bool encoding(uint8_t value) noexcept {
  const auto format = value & 0x0fU;
  const auto application = value & 0x70U;
  return value != 0xffU && (application == 0U || application == 0x10U || application == 0x30U) &&
         (format == 0U || (format >= 1U && format <= 4U) || (format >= 9U && format <= 12U));
}

// A strict-row failure is not evidence of absent CFI. Only a valid, bounded
// index and a valid candidate FDE whose range ends before pc establish NoFde.
Error classify_missing(const bt::NativeUnwindSource& source, uintptr_t pc) noexcept {
  const uintptr_t header = source.eh_frame_hdr;
  if (!bounds::ptr_in_vmas(source.ranges, source.range_count, header, 4U))
    return Error::kInvalidMetadata;
  const auto* bytes = reinterpret_cast<const uint8_t*>(header);
  if (bytes[0] != 1U || !encoding(bytes[1]) || !encoding(bytes[2]) || (bytes[2] & 0xf0U) != 0U ||
      (bytes[3] != 0xffU && !encoding(bytes[3])))
    return Error::kInvalidMetadata;
  uintptr_t cursor = header + 4U, frame = 0U, count = 0U;
  if (!bounds::read_eh_encoded(source.ranges, source.range_count, &cursor, bytes[1], header,
                               &frame) ||
      !bounds::read_eh_encoded(source.ranges, source.range_count, &cursor, bytes[2], header, &count,
                               bounds::EhField::kCountOrSize) ||
      count > 2000000U || !bounds::ptr_in_vmas(source.ranges, source.range_count, frame, 4U))
    return Error::kInvalidMetadata;
  if (count == 0U) return Error::kNoFde;
  size_t width = 0U;
  switch (bytes[3] & 0x0fU) {
    case 0U:
      width = sizeof(uintptr_t);
      break;
    case 4U:
    case 12U:
      width = 8U;
      break;
    case 2U:
    case 10U:
      width = 2U;
      break;
    case 3U:
    case 11U:
      width = 4U;
      break;
    default:
      return Error::kInvalidMetadata;
  }
  if (count > SIZE_MAX / (width * 2U) ||
      !bounds::ptr_in_vmas(source.ranges, source.range_count, cursor,
                           static_cast<size_t>(count) * width * 2U))
    return Error::kInvalidMetadata;
  uintptr_t previous = 0U;
  uintptr_t selected_pcs[5]{}, selected_fdes[5]{};
  size_t selected_count = 0U;
  for (size_t i = 0U; i < count; ++i) {
    uintptr_t entry_pc = 0U, entry_fde = 0U;
    if (!bounds::read_eh_encoded(source.ranges, source.range_count, &cursor, bytes[3], header,
                                 &entry_pc) ||
        !bounds::read_eh_encoded(source.ranges, source.range_count, &cursor, bytes[3], header,
                                 &entry_fde) ||
        (i != 0U && entry_pc < previous) ||
        !bounds::ptr_in_vmas(source.ranges, source.range_count, entry_fde, 8U))
      return Error::kInvalidMetadata;
    previous = entry_pc;
    if (entry_pc <= pc) {
      if (selected_count == 5U) {
        for (size_t j = 1U; j < selected_count; ++j) {
          selected_pcs[j - 1U] = selected_pcs[j];
          selected_fdes[j - 1U] = selected_fdes[j];
        }
        --selected_count;
      }
      selected_pcs[selected_count] = entry_pc;
      selected_fdes[selected_count++] = entry_fde;
    }
  }
  if (selected_count == 0U) return Error::kNoFde;
  const uintptr_t selected_pc = selected_pcs[selected_count - 1U];
  bt::NativeUnwindRow candidate;
  if (!bt::read_native_unwind_fde(source, selected_fdes[selected_count - 1U], selected_pc,
                                  &candidate) ||
      candidate.descriptor.region_begin != selected_pc)
    return Error::kInvalidMetadata;
  if (pc < candidate.descriptor.region_end) return Error::kInvalidMetadata;
  // Match the native reader's bounded signal aliases. A bad overlapping alias
  // cannot turn present unsupported metadata into a clean no-FDE fallback.
  for (size_t i = selected_count - 1U; i != 0U; --i) {
    const uintptr_t alias_pc = selected_pcs[i - 1U];
    if (selected_pc - alias_pc > 1U) break;
    bt::NativeUnwindRow alias;
    if (!bt::read_native_unwind_fde(source, selected_fdes[i - 1U], alias_pc, &alias) ||
        alias.descriptor.region_begin != alias_pc ||
        (alias.descriptor.signal_frame && pc < alias.descriptor.region_end))
      return Error::kInvalidMetadata;
  }
  return Error::kNoFde;
}

void clear(Lease& lease) noexcept {
  lease.source = {};
  lease.row = {};
  lease.language = x64_original::Language::kUnknown;
  lease.target = 0U;
  lease.range_count = 0U;
  lease.phase = Phase::kEmpty;
}

constexpr size_t kInitDepNodes = 512U;
constexpr size_t kInitDepEdges = 2048U;
constexpr size_t kInitDepStrings = 65536U;
constexpr size_t kMaxDepNodes = 65536U;
constexpr size_t kMaxDepEdges = 262144U;
constexpr size_t kMaxDepStrings = size_t{16U} * 1024U * 1024U;
constexpr uint32_t kNoDepString = UINT32_MAX;

struct DepNode {
  uintptr_t bias = 0U;
  uintptr_t dynamic = 0U;
  const ElfW(Phdr) * live_phdr = nullptr;
  size_t phnum = 0U;
  uintptr_t probe_addr = 0U;
  uint32_t name_off = kNoDepString;
  uint32_t soname_off = kNoDepString;
  uint32_t needed_begin = 0U;
  uint32_t needed_count = 0U;
  dev_t stat_dev = 0;
  ino_t stat_ino = 0;
  bool stat_checked = false;
  bool have_stat = false;
};

struct DepGraph {
  uintptr_t main_phdr = 0U;
  unsigned long main_phnum = 0UL;
  DepNode* nodes = nullptr;
  size_t node_cap = 0U;
  size_t node_count = 0U;
  size_t seen_nodes = 0U;
  uint32_t* needed_offs = nullptr;
  size_t edge_cap = 0U;
  size_t needed_count = 0U;
  size_t seen_edges = 0U;
  char* strings = nullptr;
  size_t str_cap = 0U;
  size_t string_used = 0U;
  size_t seen_strings = 0U;
  size_t* queue = nullptr;
  size_t* cand_indices = nullptr;
  uint8_t* visited = nullptr;
  bool overflowed = false;
  bool incomplete = false;
};

class DepGraphMapping {
 public:
  DepGraphMapping() noexcept = default;
  DepGraphMapping(const DepGraphMapping&) = delete;
  DepGraphMapping& operator=(const DepGraphMapping&) = delete;
  ~DepGraphMapping() { release(); }

  void release() noexcept {
    if (mapping_ != MAP_FAILED && mapping_size_ != 0U) {
      (void)raw_sys::sys_munmap(mapping_, mapping_size_);
    }
    mapping_ = MAP_FAILED;
    mapping_size_ = 0U;
    graph_ = {};
  }

  [[nodiscard]] bool allocate(size_t node_cap, size_t edge_cap, size_t str_cap) noexcept {
    release();
    if (node_cap == 0U || node_cap > kMaxDepNodes || edge_cap > kMaxDepEdges ||
        str_cap > kMaxDepStrings) {
      return false;
    }
    auto align_up = [](size_t v, size_t a) noexcept -> size_t {
      if (v > SIZE_MAX - (a - 1U)) return SIZE_MAX;
      return (v + (a - 1U)) & ~(a - 1U);
    };
    auto add_array = [&](size_t& off, size_t count, size_t elem_size, size_t align,
                         size_t& out_off) noexcept -> bool {
      off = align_up(off, align);
      if (off == SIZE_MAX || (elem_size != 0U && count > (SIZE_MAX - off) / elem_size))
        return false;
      out_off = off;
      off += count * elem_size;
      return true;
    };
    size_t total = 0U;
    size_t nodes_off = 0U, edges_off = 0U, queue_off = 0U, cand_idx_off = 0U, visited_off = 0U,
           str_off = 0U;
    if (!add_array(total, node_cap, sizeof(DepNode), alignof(DepNode), nodes_off) ||
        !add_array(total, edge_cap, sizeof(uint32_t), alignof(uint32_t), edges_off) ||
        !add_array(total, node_cap, sizeof(size_t), alignof(size_t), queue_off) ||
        !add_array(total, node_cap, sizeof(size_t), alignof(size_t), cand_idx_off) ||
        !add_array(total, node_cap, sizeof(uint8_t), alignof(uint8_t), visited_off) ||
        !add_array(total, str_cap, sizeof(char), alignof(char), str_off)) {
      return false;
    }
    total = align_up(total, 4096U);
    if (total == SIZE_MAX || total == 0U) return false;
    void* mem = raw_sys::sys_mmap(nullptr, total, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0U);
    if (mem == MAP_FAILED) return false;
    mapping_ = mem;
    mapping_size_ = total;
    auto* base = static_cast<uint8_t*>(mem);
    graph_ = {};
    graph_.nodes = reinterpret_cast<DepNode*>(base + nodes_off);
    graph_.node_cap = node_cap;
    graph_.needed_offs = reinterpret_cast<uint32_t*>(base + edges_off);
    graph_.edge_cap = edge_cap;
    graph_.queue = reinterpret_cast<size_t*>(base + queue_off);
    graph_.cand_indices = reinterpret_cast<size_t*>(base + cand_idx_off);
    graph_.visited = base + visited_off;
    graph_.strings = reinterpret_cast<char*>(base + str_off);
    graph_.str_cap = str_cap;
    return true;
  }

  [[nodiscard]] DepGraph* get() noexcept { return mapping_ == MAP_FAILED ? nullptr : &graph_; }

 private:
  void* mapping_ = MAP_FAILED;
  size_t mapping_size_ = 0U;
  DepGraph graph_{};
};

size_t bounded_dep_strlen(const char* s, size_t max_avail, size_t max_len) noexcept {
  if (s == nullptr || max_avail == 0U || max_len == 0U) return 0U;
  size_t len = 0U;
  const size_t lim = max_avail < max_len ? max_avail : max_len;
  while (len < lim && s[len] != '\0') ++len;
  if (len == 0U || len == max_avail || len == max_len) return 0U;
  return len;
}

uint32_t append_dep_string(DepGraph& g, const char* s, size_t max_avail,
                           size_t max_len = 1024U) noexcept {
  const size_t len = bounded_dep_strlen(s, max_avail, max_len);
  if (len == 0U) {
    g.incomplete = true;
    return kNoDepString;
  }
  g.seen_strings += len + 1U;
  if (len + 1U > g.str_cap - g.string_used) {
    g.overflowed = true;
    return kNoDepString;
  }
  const uint32_t off = static_cast<uint32_t>(g.string_used);
  std::memcpy(g.strings + off, s, len + 1U);
  g.string_used += len + 1U;
  return off;
}

const char* path_basename(const char* s) noexcept {
  if (s == nullptr) return "";
  const char* slash = std::strrchr(s, '/');
  return slash != nullptr ? (slash + 1) : s;
}

bool ensure_node_stat(const DepGraph& g, DepNode& node) noexcept {
  if (node.stat_checked) return node.have_stat;
  node.stat_checked = true;
  node.have_stat = false;
  if (node.name_off == kNoDepString) return false;
  const char* name = g.strings + node.name_off;
  if (name[0] == '\0') return false;
  struct stat st{};
  if (::stat(name, &st) == 0) {
    node.stat_dev = st.st_dev;
    node.stat_ino = st.st_ino;
    node.have_stat = true;
  }
  return node.have_stat;
}

bool compute_origin_dir(const char* path, const char* override_origin, char* out,
                        size_t out_cap) noexcept {
  if (out == nullptr || out_cap == 0U) return false;
  if (override_origin != nullptr && override_origin[0] != '\0') {
    const size_t n = std::strlen(override_origin);
    if (n >= out_cap) return false;
    std::memcpy(out, override_origin, n + 1U);
    return true;
  }
  if (path == nullptr || path[0] == '\0') return false;
  const char* slash = std::strrchr(path, '/');
  if (slash == nullptr) {
    if (out_cap < 2U) return false;
    out[0] = '.';
    out[1] = '\0';
    return true;
  }
  const size_t dir_len = slash == path ? 1U : static_cast<size_t>(slash - path);
  if (dir_len >= out_cap) return false;
  std::memcpy(out, path, dir_len);
  out[dir_len] = '\0';
  return true;
}

bool expand_origin_tokens(const char* expr, size_t expr_len, const char* origin_dir, char* out,
                          size_t out_cap) noexcept {
  if (expr == nullptr || out == nullptr || out_cap == 0U) return false;
  size_t dst = 0U;
  size_t i = 0U;
  while (i < expr_len) {
    const bool brace = (expr_len - i >= 9U && std::memcmp(expr + i, "${ORIGIN}", 9U) == 0);
    const bool bare = !brace && (expr_len - i >= 7U && std::memcmp(expr + i, "$ORIGIN", 7U) == 0) &&
                      (i + 7U == expr_len || expr[i + 7U] == '/' || expr[i + 7U] == ':');
    if (brace || bare) {
      if (origin_dir == nullptr || origin_dir[0] == '\0') return false;
      const size_t olen = std::strlen(origin_dir);
      if (olen >= out_cap - dst) return false;
      std::memcpy(out + dst, origin_dir, olen);
      dst += olen;
      i += brace ? 9U : 7U;
      continue;
    }
    // The loader may expand other tokens, including LIB and PLATFORM. Their
    // unresolved spelling cannot establish that a dependency is unrelated.
    if (expr[i] == '$') return false;
    if (dst + 1U >= out_cap) return false;
    out[dst++] = expr[i++];
  }
  out[dst] = '\0';
  return true;
}

bool path_expr_matches_node(const DepGraph& g, const char* cur_name, const char* cur_origin,
                            const char* need, DepNode& dst) noexcept {
  if (need == nullptr || need[0] == '\0') return false;
  if (dst.name_off == kNoDepString) return false;
  const char* dst_name = g.strings + dst.name_off;
  if (std::strcmp(dst_name, need) == 0) return true;
  char origin_dir[1024]{};
  const char* origin_ptr = compute_origin_dir(cur_name, cur_origin, origin_dir, sizeof(origin_dir))
                               ? origin_dir
                               : nullptr;
  char expanded[1024]{};
  const char* candidate_path = need;
  if (std::strchr(need, '$') != nullptr) {
    if (!expand_origin_tokens(need, std::strlen(need), origin_ptr, expanded, sizeof(expanded)))
      return false;
    candidate_path = expanded;
    if (std::strcmp(dst_name, candidate_path) == 0) return true;
  }
  struct stat st{};
  if (::stat(candidate_path, &st) == 0 && ensure_node_stat(g, dst) && st.st_dev == dst.stat_dev &&
      st.st_ino == dst.stat_ino)
    return true;
  // Names and aliases can be removed or replaced after the loader bound the
  // dependency, and relative names can change meaning after chdir(). A failed
  // filesystem match is not proof that this loaded image was unrelated.
  return false;
}

bool needed_matches_node(const DepGraph& g, const DepNode& src, const char* src_origin,
                         const char* need, DepNode& dst) noexcept {
  if (need == nullptr || need[0] == '\0') return false;
  const char* src_name = src.name_off != kNoDepString ? g.strings + src.name_off : nullptr;
  if (std::strchr(need, '/') != nullptr || std::strchr(need, '$') != nullptr) {
    return path_expr_matches_node(g, src_name, src_origin, need, dst);
  }
  const char* dst_name = dst.name_off != kNoDepString ? g.strings + dst.name_off : nullptr;
  const char* dst_soname = dst.soname_off != kNoDepString ? g.strings + dst.soname_off : nullptr;
  if (dst_soname != nullptr && std::strcmp(dst_soname, need) == 0) return true;
  return dst_name != nullptr && std::strcmp(path_basename(dst_name), need) == 0;
}

size_t resolve_needed_candidates(DepGraph& g, size_t cur_idx, const char* cur_origin,
                                 const char* need) noexcept {
  size_t cand_count = 0U;
  DepNode& cur = g.nodes[cur_idx];
  for (size_t j = 0U; j != g.node_count; ++j) {
    if (j == cur_idx) continue;
    if (needed_matches_node(g, cur, cur_origin, need, g.nodes[j])) {
      g.cand_indices[cand_count++] = j;
    }
  }
  // Interposition can bind relocations and handle lookups to a different image
  // from the loader's DT_NEEDED dependency. Such witnesses cannot rule out any
  // matching image: keep every candidate so closing the handle cannot bypass
  // teardown of a source still retained through an ambiguous dependency name.
  return cand_count;
}

int collect_dep_graph_node(dl_phdr_info* info, size_t, void* opaque) noexcept {
  auto& g = *static_cast<DepGraph*>(opaque);
  if (info == nullptr || info->dlpi_phdr == nullptr || info->dlpi_phnum == 0U) {
    g.incomplete = true;
    return 0;
  }
  if (g.main_phdr != 0U && g.main_phnum != 0UL &&
      reinterpret_cast<uintptr_t>(info->dlpi_phdr) == g.main_phdr &&
      info->dlpi_phnum == g.main_phnum) {
    return 0;
  }
  if (info->dlpi_phnum > kPhdrCapacity) {
    g.incomplete = true;
    return 0;
  }
  const uintptr_t bias = static_cast<uintptr_t>(info->dlpi_addr);
  const char* name = info->dlpi_name != nullptr ? info->dlpi_name : "";
  if (alloc_detail::is_immortal_system_elf(name, bias, info->dlpi_phdr, info->dlpi_phnum)) {
    return 0;
  }
  Range readable[kPhdrCapacity]{};
  size_t readable_count = 0U;
  uintptr_t dynamic = 0U;
  size_t dynamic_size = 0U;
  uintptr_t exec_probe = 0U;
  uintptr_t read_probe = 0U;
  for (size_t i = 0U; i != info->dlpi_phnum; ++i) {
    const auto& p = info->dlpi_phdr[i];
    if (p.p_vaddr > UINTPTR_MAX - bias || p.p_memsz > UINTPTR_MAX - bias - p.p_vaddr) {
      g.incomplete = true;
      return 0;
    }
    const uintptr_t begin = bias + p.p_vaddr;
    if (p.p_type == PT_LOAD && (p.p_flags & PF_R) != 0U && p.p_memsz != 0U) {
      if (readable_count < kPhdrCapacity) readable[readable_count++] = {begin, begin + p.p_memsz};
      if ((p.p_flags & PF_X) != 0U && exec_probe == 0U) exec_probe = begin;
      if (read_probe == 0U) read_probe = begin;
    } else if (p.p_type == PT_DYNAMIC && dynamic == 0U) {
      dynamic = begin;
      dynamic_size = p.p_memsz;
    }
  }
  if (readable_count == 0U) {
    g.incomplete = true;
    return 0;
  }
  ++g.seen_nodes;
  const ParsedDynamicTable dt = parse_dynamic_table(dynamic, dynamic_size, readable, readable_count,
                                                    bias, info->dlpi_phdr, info->dlpi_phnum);
  if ((dynamic != 0U && !dt.valid) || dt.duplicate_soname_metadata ||
      (dt.have_soname && dt.soname_index >= dt.strings_size))
    g.incomplete = true;
  if (g.node_count >= g.node_cap) {
    g.overflowed = true;
    if (name[0] != '\0') {
      const size_t nlen = bounded_dep_strlen(name, 1024U, 1024U);
      if (nlen != 0U)
        g.seen_strings += nlen + 1U;
      else
        g.incomplete = true;
    }
    if (dt.valid) {
      if (dt.have_soname && !dt.duplicate_soname_metadata && dt.soname_index < dt.strings_size) {
        const size_t slen =
            bounded_dep_strlen(reinterpret_cast<const char*>(dt.strings + dt.soname_index),
                               dt.strings_size - dt.soname_index, 1024U);
        if (slen != 0U)
          g.seen_strings += slen + 1U;
        else
          g.incomplete = true;
      }
      for (size_t i = 0U; i < dt.dyn_count; ++i) {
        if (dt.dyn[i].d_tag == DT_NULL) break;
        if (dt.dyn[i].d_tag != DT_NEEDED) continue;
        const size_t str_idx = static_cast<size_t>(dt.dyn[i].d_un.d_val);
        if (str_idx >= dt.strings_size) {
          g.incomplete = true;
          continue;
        }
        const size_t nlen = bounded_dep_strlen(reinterpret_cast<const char*>(dt.strings + str_idx),
                                               dt.strings_size - str_idx, 1024U);
        if (nlen != 0U) {
          g.seen_strings += nlen + 1U;
          ++g.seen_edges;
        } else {
          g.incomplete = true;
        }
      }
    }
    return 0;
  }
  DepNode& node = g.nodes[g.node_count++];
  node = {};
  node.bias = bias;
  node.dynamic = dynamic;
  node.live_phdr = info->dlpi_phdr;
  node.phnum = info->dlpi_phnum;
  node.probe_addr = exec_probe != 0U ? exec_probe : read_probe;
  if (name[0] != '\0') node.name_off = append_dep_string(g, name, 1024U);
  if (!dt.valid) return 0;
  if (dt.have_soname && !dt.duplicate_soname_metadata && dt.soname_index < dt.strings_size) {
    node.soname_off =
        append_dep_string(g, reinterpret_cast<const char*>(dt.strings + dt.soname_index),
                          dt.strings_size - dt.soname_index);
  }
  node.needed_begin = static_cast<uint32_t>(g.needed_count);
  for (size_t i = 0U; i < dt.dyn_count; ++i) {
    if (dt.dyn[i].d_tag == DT_NULL) break;
    if (dt.dyn[i].d_tag != DT_NEEDED) continue;
    const size_t str_idx = static_cast<size_t>(dt.dyn[i].d_un.d_val);
    if (str_idx >= dt.strings_size) {
      g.incomplete = true;
      continue;
    }
    const char* raw_need = reinterpret_cast<const char*>(dt.strings + str_idx);
    ++g.seen_edges;
    const uint32_t off = append_dep_string(g, raw_need, dt.strings_size - str_idx);
    if (off == kNoDepString) continue;
    if (g.needed_count >= g.edge_cap) {
      g.overflowed = true;
      continue;
    }
    g.needed_offs[g.needed_count++] = off;
    ++node.needed_count;
  }
  return 0;
}

HandleRefResult handle_reaches_image_via_needed(void* handle, const Image& target_image,
                                                Workspace& work) noexcept {
  DepGraphMapping dep_map;
  size_t node_cap = kInitDepNodes;
  size_t edge_cap = kInitDepEdges;
  size_t str_cap = kInitDepStrings;
  const uintptr_t main_phdr = static_cast<uintptr_t>(::getauxval(AT_PHDR));
  const unsigned long main_phnum = ::getauxval(AT_PHNUM);
  bool complete = false;
  for (unsigned attempt = 0U; attempt != 4U; ++attempt) {
    if (!dep_map.allocate(node_cap, edge_cap, str_cap)) {
      return HandleRefResult::kIndeterminate;
    }
    DepGraph& g = *dep_map.get();
    g.main_phdr = main_phdr;
    g.main_phnum = main_phnum;
    // Bounds and malformed metadata may hide a real dependency. Only a fully
    // represented graph can establish that a handle does not retain an image.
    if (system_phdr::iterate(collect_dep_graph_node, &g) != 0 || g.incomplete)
      return HandleRefResult::kIndeterminate;
    if (!g.overflowed) {
      complete = true;
      break;
    }
    auto grow = [](size_t cur, size_t seen, size_t headroom, size_t limit) noexcept -> size_t {
      size_t req = seen <= limit - headroom ? seen + headroom : limit;
      if (req < cur) req = cur;
      if (seen > cur && cur <= limit / 2U && cur * 2U > req) req = cur * 2U;
      return req > limit ? limit : req;
    };
    if (g.seen_nodes > kMaxDepNodes || g.seen_edges > kMaxDepEdges ||
        g.seen_strings > kMaxDepStrings) {
      return HandleRefResult::kIndeterminate;
    }
    node_cap = grow(node_cap, g.seen_nodes, 64U, kMaxDepNodes);
    edge_cap = grow(edge_cap, g.seen_edges, 256U, kMaxDepEdges);
    str_cap = grow(str_cap, g.seen_strings, 16384U, kMaxDepStrings);
  }
  if (!complete) return HandleRefResult::kIndeterminate;
  DepGraph& g = *dep_map.get();

  size_t target_idx = g.node_count;
  for (size_t i = 0U; i != g.node_count; ++i) {
    const auto& n = g.nodes[i];
    if (n.bias == target_image.bias && n.dynamic == target_image.dynamic &&
        n.live_phdr == target_image.live_phdr && n.phnum == target_image.phnum) {
      target_idx = i;
      break;
    }
  }
  if (target_idx == g.node_count) return HandleRefResult::kIndeterminate;

#if defined(__GLIBC__)
  link_map* root_map = nullptr;
  if (::dlinfo(handle, RTLD_DI_LINKMAP, reinterpret_cast<void*>(&root_map)) == 0 &&
      root_map != nullptr) {
    size_t root_idx = g.node_count;
    const auto root_dyn = reinterpret_cast<uintptr_t>(root_map->l_ld);
    for (size_t i = 0U; i != g.node_count; ++i) {
      if (g.nodes[i].bias == root_map->l_addr && g.nodes[i].dynamic == root_dyn) {
        root_idx = i;
        break;
      }
    }
    if (root_idx < g.node_count) {
      if (root_idx == target_idx) return HandleRefResult::kYes;
      char root_origin_buf[1024]{};
      const char* root_origin = nullptr;
      // RTLD_DI_ORIGIN copies an unbounded loader string into its argument.
      // Derive a bounded origin only from an absolute loader name: a relative
      // name no longer identifies the original directory after chdir().
      if (root_map->l_name != nullptr && root_map->l_name[0] == '/' &&
          compute_origin_dir(root_map->l_name, nullptr, root_origin_buf, sizeof(root_origin_buf))) {
        root_origin = root_origin_buf;
      }
      std::memset(g.visited, 0, g.node_count);
      size_t head = 0U;
      size_t tail = 0U;
      g.visited[root_idx] = 1U;
      g.queue[tail++] = root_idx;
      while (head < tail) {
        const size_t cur_idx = g.queue[head++];
        const DepNode& cur = g.nodes[cur_idx];
        char cur_origin_buf[1024]{};
        const char* cur_origin = cur_idx == root_idx ? root_origin : nullptr;
        if (cur_idx != root_idx && cur.name_off != kNoDepString) {
          const char* cur_name = g.strings + cur.name_off;
          if (cur_name[0] == '/' &&
              compute_origin_dir(cur_name, nullptr, cur_origin_buf, sizeof(cur_origin_buf)))
            cur_origin = cur_origin_buf;
        }
        for (uint32_t e = 0U; e != cur.needed_count; ++e) {
          const char* need = g.strings + g.needed_offs[cur.needed_begin + e];
          if (cur_origin == nullptr && (std::strstr(need, "$ORIGIN") != nullptr ||
                                        std::strstr(need, "${ORIGIN}") != nullptr)) {
            continue;
          }
          const size_t n_cands = resolve_needed_candidates(g, cur_idx, cur_origin, need);
          for (size_t k = 0U; k != n_cands; ++k) {
            const size_t j = g.cand_indices[k];
            if (j == target_idx) return HandleRefResult::kYes;
            if (g.visited[j] != 0U) continue;
            g.visited[j] = 1U;
            g.queue[tail++] = j;
          }
        }
      }
      // DT_NEEDED may have loaded an image through an alias that dlpi_name
      // does not expose, even when that image has a different SONAME. A later
      // image can match the spelling without being the bound dependency.
      // Names alone establish possible edges, not an exhaustive closure.
      // Even a root without DT_NEEDED can retain other images through lazy
      // symbol bindings, which are not represented in this graph.
      return HandleRefResult::kIndeterminate;
    }
  }
#endif

  std::memset(g.visited, 0, g.node_count);
  size_t head = 0U;
  size_t tail = 0U;
  g.visited[target_idx] = 1U;
  g.queue[tail++] = target_idx;
  while (head < tail) {
    const size_t cur_idx = g.queue[head++];
    for (size_t j = 0U; j != g.node_count; ++j) {
      if (g.visited[j] != 0U) continue;
      const DepNode& parent = g.nodes[j];
      for (uint32_t e = 0U; e != parent.needed_count; ++e) {
        const char* need = g.strings + g.needed_offs[parent.needed_begin + e];
        if (!needed_matches_node(g, parent, nullptr, need, g.nodes[cur_idx])) continue;
        const size_t n_cands = resolve_needed_candidates(g, j, nullptr, need);
        bool reaches_cur = false;
        for (size_t k = 0U; k != n_cands; ++k) {
          if (g.cand_indices[k] == cur_idx) {
            reaches_cur = true;
            break;
          }
        }
        if (reaches_cur) {
          g.visited[j] = 1U;
          g.queue[tail++] = j;
          break;
        }
      }
    }
  }
  for (size_t k = 1U; k != tail; ++k) {
    const DepNode& parent = g.nodes[g.queue[k]];
    if (parent.probe_addr == 0U) continue;
    WorkImage cand(work);
    if (cand.get() == nullptr) break;
    if (find_image(parent.probe_addr, *cand.get()) != Error::kNone) continue;
    const Image& pimg = *cand.get();
    if (pimg.bias != parent.bias || pimg.dynamic != parent.dynamic) continue;
    for (size_t w = 0U; w != pimg.witness_count; ++w) {
      if (reinterpret_cast<uintptr_t>(::dlsym(handle, pimg.witnesses[w].name)) ==
          pimg.witnesses[w].address) {
        return HandleRefResult::kYes;
      }
    }
  }
  // Without a proven root identity, failed lookups cannot rule out a parent:
  // it may export no witnesses, or a sibling may shadow all of them. This
  // fallback establishes positive references only, including on Bionic.
  return HandleRefResult::kIndeterminate;
}
}  // namespace

Error release(Lease* lease) noexcept {
  if (lease == nullptr) return Error::kInvalidArgument;
  if (lease->module_count > kModuleCapacity) return Error::kInvalidArgument;
  lease->phase = Phase::kReleasePending;
  while (lease->module_count != 0U) {
    const size_t index = lease->module_count - 1U;
    if (lease->handles[index] == nullptr) return Error::kReleaseFailed;
#if YUKIIHOOK_ENABLE_SYMBOL_HOOK
    const int closed = detail::symbol_native_source_pin_close(lease->handles[index]);
#else
    const int closed = ::dlclose(lease->handles[index]);
#endif
    if (closed != 0) return Error::kReleaseFailed;
    lease->handles[index] = nullptr;
    lease->module_bases[index] = 0U;
    --lease->module_count;
  }
  clear(*lease);
  return Error::kNone;
}

Error retain_reference(Lease* lease, uintptr_t address, bool executable) noexcept {
  if (lease == nullptr || address == 0U ||
      (lease->phase != Phase::kReady && lease->phase != Phase::kAcquiring))
    return Error::kInvalidArgument;
  WorkMapping work;
  const Error result =
      work.get() == nullptr ? Error::kOutOfMemory : pin(*work.get(), *lease, address, executable);
  if (result != Error::kNone) lease->phase = Phase::kReleasePending;
  return result;
}

namespace {
Error acquire_impl(uintptr_t exact_pc, Lease* output, bool require_unwind) noexcept {
  if (output == nullptr || exact_pc == 0U) return Error::kInvalidArgument;
  if (output->active() || output->module_count != 0U) return Error::kAlreadyAcquired;
  output->phase = Phase::kAcquiring;
  auto fail = [&](Error error) noexcept {
    return release(output) == Error::kNone ? error : Error::kReleaseFailed;
  };
  WorkMapping work;
  if (work.get() == nullptr) return fail(Error::kOutOfMemory);
  PinnedImage source;
  Error error = pin(*work.get(), *output, exact_pc, true, &source);
  if (error != Error::kNone) return fail(error);
  output->target = exact_pc;
  output->source.eh_frame_hdr = source.unwind;
  if (!require_unwind) {
    output->row = {};
    output->language = x64_original::Language::kUnknown;
    output->phase = Phase::kReady;
    return Error::kNone;
  }
  if (source.unwind == 0U) return fail(Error::kNoUnwind);
  if (!bt::find_native_unwind_row(output->source, exact_pc, &output->row))
    return fail(classify_missing(output->source, exact_pc));
  const uintptr_t personality = output->row.descriptor.personality.value;
  if (personality != 0U) {
    error = pin(*work.get(), *output, personality, true);
    if (error != Error::kNone) return fail(error);
    const auto linked = reinterpret_cast<uintptr_t>(&yukiihook_linked_gxx_personality);
    bool known = linked != 0U && personality == linked;
    for (size_t i = 0U; i < output->module_count; ++i)
      if (reinterpret_cast<uintptr_t>(::dlsym(output->handles[i], "__gxx_personality_v0")) ==
          personality)
        known = true;
    if (!known) return fail(Error::kUnsupportedPersonality);
    output->language = x64_original::Language::kGccLlvmItanium;
  }
  const uintptr_t language_data = output->row.descriptor.lsda.value;
  if (language_data != 0U) {
    if (personality == 0U) return fail(Error::kInvalidMetadata);
    error = pin(*work.get(), *output, language_data, false);
    if (error != Error::kNone) return fail(error);
  }
  output->phase = Phase::kReady;
  return Error::kNone;
}
}  // namespace

Error acquire(uintptr_t exact_pc, Lease* output) noexcept {
  return acquire_impl(exact_pc, output, true);
}

Error acquire_code(uintptr_t exact_pc, Lease* output) noexcept {
  return acquire_impl(exact_pc, output, false);
}

Error verify_dso_handle(void* handle, const dl_phdr_info& image,
                        [[maybe_unused]] uintptr_t pc) noexcept {
  if (handle == nullptr || handle == RTLD_DEFAULT || handle == RTLD_NEXT)
    return Error::kIdentityUnavailable;
#if defined(__GLIBC__)
  for (size_t i = 0; i < image.dlpi_phnum; ++i) {
    const auto& phdr = image.dlpi_phdr[i];
    if (phdr.p_type == PT_DYNAMIC && phdr.p_vaddr <= UINTPTR_MAX - image.dlpi_addr &&
        matches_link_map(handle, image.dlpi_addr, image.dlpi_addr + phdr.p_vaddr))
      return Error::kNone;
  }
  return Error::kIdentityUnavailable;
#else
  if (image.dlpi_phdr == nullptr || image.dlpi_phnum == 0U || image.dlpi_phnum > kPhdrCapacity)
    return Error::kIdentityUnavailable;
  WorkMapping work;
  if (work.get() == nullptr) return Error::kOutOfMemory;
  WorkImage captured(*work.get());
  if (captured.get() == nullptr) return Error::kCapacity;
  struct VerifyScan {
    uintptr_t pc;
    uintptr_t main_phdr;
    unsigned long main_phnum;
    ElfW(Addr) expected_addr;
    const ElfW(Phdr) * expected_phdrs;
    ElfW(Half) expected_phnum;
    Image* image;
    Error error = Error::kNoImage;
  } vscan{pc,
          static_cast<uintptr_t>(::getauxval(AT_PHDR)),
          ::getauxval(AT_PHNUM),
          image.dlpi_addr,
          image.dlpi_phdr,
          image.dlpi_phnum,
          captured.get(),
          Error::kNoImage};
  (void)system_phdr::iterate(
      [](dl_phdr_info* info, size_t, void* opaque) noexcept -> int {
        auto& v = *static_cast<VerifyScan*>(opaque);
        if (info == nullptr || info->dlpi_phdr == nullptr || info->dlpi_addr != v.expected_addr ||
            info->dlpi_phnum != v.expected_phnum ||
            std::memcmp(info->dlpi_phdr, v.expected_phdrs,
                        size_t{v.expected_phnum} * sizeof(ElfW(Phdr))) != 0)
          return 0;
        // Only the live headers matter here; omit dlpi_name so long loader
        // paths do not exhaust the snapshot name buffer while holding the lock.
        dl_phdr_info live_headers{};
        live_headers.dlpi_addr = info->dlpi_addr;
        live_headers.dlpi_phdr = info->dlpi_phdr;
        live_headers.dlpi_phnum = info->dlpi_phnum;
        Scan inner{v.pc, v.main_phdr, v.main_phnum, v.image, Error::kNoImage};
        (void)capture(&live_headers, sizeof(live_headers), &inner);
        v.error = inner.error;
        return 1;
      },
      &vscan);
  if (vscan.error == Error::kNoImage) return Error::kIdentityUnavailable;
  if (vscan.error != Error::kNone) return vscan.error;
  void* main_handle = ::dlopen(nullptr, RTLD_NOW | RTLD_LOCAL);
  if (main_handle == nullptr) return Error::kIdentityUnavailable;
  const bool matched = proves_handle(handle, *captured.get(), main_handle);
#if YUKIIHOOK_ENABLE_SYMBOL_HOOK
  const int closed = detail::symbol_native_source_pin_close(main_handle);
#else
  const int closed = ::dlclose(main_handle);
#endif
  if (closed != 0) return Error::kReleaseFailed;
  return matched ? Error::kNone : Error::kIdentityUnavailable;
#endif
}

HandleRefResult handle_references_image(void* handle, uintptr_t address) noexcept {
  if (handle == nullptr || handle == RTLD_DEFAULT || handle == RTLD_NEXT || address == 0U)
    return HandleRefResult::kNo;
  WorkMapping work;
  if (work.get() == nullptr) return HandleRefResult::kIndeterminate;
  WorkImage captured(*work.get());
  if (captured.get() == nullptr) return HandleRefResult::kIndeterminate;
  const Error found = find_image(address, *captured.get());
  if (found == Error::kNoImage) return HandleRefResult::kNo;
  if (found != Error::kNone) return HandleRefResult::kIndeterminate;
  if (captured.get()->main) return HandleRefResult::kNo;
  const Image& image = *captured.get();
  if (image.name[0] != '\0' &&
      alloc_detail::is_immortal_system_elf(image.name, image.bias, image.phdrs, image.phnum)) {
    return HandleRefResult::kNo;
  }
  void* main_handle = ::dlopen(nullptr, RTLD_NOW | RTLD_LOCAL);
  if (main_handle != nullptr) {
    const bool is_main = (handle == main_handle);
#if YUKIIHOOK_ENABLE_SYMBOL_HOOK
    (void)detail::symbol_native_source_pin_close(main_handle);
#else
    (void)::dlclose(main_handle);
#endif
    if (is_main) return HandleRefResult::kNo;
  }
#if defined(__GLIBC__)
  if (proves_handle(handle, image, nullptr)) return HandleRefResult::kYes;
#endif
  for (size_t i = 0U; i < image.witness_count; ++i)
    if (reinterpret_cast<uintptr_t>(::dlsym(handle, image.witnesses[i].name)) ==
        image.witnesses[i].address)
      return HandleRefResult::kYes;
  return handle_reaches_image_via_needed(handle, image, *work.get());
}

}  // namespace yukiihook::x64_source

#pragma GCC visibility pop

#endif  // defined(__linux__) && defined(__x86_64__)
