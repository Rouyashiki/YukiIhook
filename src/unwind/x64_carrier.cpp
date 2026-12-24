// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/x64_carrier.hpp"

#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))

#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#if defined(__ANDROID__)
#include <android/dlext.h>
#include <sys/system_properties.h>
#endif

#include <atomic>
#include <cstdio>
#include <cstring>

#include "internal/arena.hpp"
#include "internal/bounds.hpp"
#include "internal/config.hpp"
#include "internal/pool.hpp"
#include "internal/raw_sys.hpp"
#include "internal/sig_guard.hpp"
#include "internal/symbol_hook.hpp"
#include "internal/system_phdr.hpp"

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif
#ifndef MFD_ALLOW_SEALING
#define MFD_ALLOW_SEALING 0x0002U
#endif
#ifndef F_ADD_SEALS
#define F_ADD_SEALS 1033
#endif
#ifndef F_SEAL_SEAL
#define F_SEAL_SEAL 0x0001
#define F_SEAL_SHRINK 0x0002
#define F_SEAL_GROW 0x0004
#define F_SEAL_WRITE 0x0008
#endif

namespace yukiihook::x64_carrier {
namespace {
namespace image = elf_image;
constexpr uintptr_t kAlignment = image::kSegmentSize;
constexpr unsigned kCandidates = 64;
constexpr size_t kMaxLiveCarriers = 4096U;
std::atomic<uint64_t> next_identity{1};

struct LiveCarrierSlot {
  std::atomic<uintptr_t> base{0U};
  std::atomic<size_t> span{0U};
};

arena::InternalMutex g_carrier_registry_mutex{};
LiveCarrierSlot g_live_carriers[kMaxLiveCarriers]{};
std::atomic<size_t> g_live_carrier_limit{0U};

void register_live_carrier(uintptr_t base, size_t span) noexcept {
  if (base == 0U || span == 0U) return;
  arena::LockGuard<arena::InternalMutex> lock(g_carrier_registry_mutex);
  for (size_t i = 0U; i != kMaxLiveCarriers; ++i) {
    if (g_live_carriers[i].base.load(std::memory_order_relaxed) == base) {
      g_live_carriers[i].span.store(span, std::memory_order_release);
      return;
    }
  }
  for (size_t i = 0U; i != kMaxLiveCarriers; ++i) {
    if (g_live_carriers[i].base.load(std::memory_order_relaxed) == 0U) {
      g_live_carriers[i].span.store(span, std::memory_order_relaxed);
      const size_t cur_limit = g_live_carrier_limit.load(std::memory_order_relaxed);
      if (i + 1U > cur_limit) {
        g_live_carrier_limit.store(i + 1U, std::memory_order_release);
      }
      g_live_carriers[i].base.store(base, std::memory_order_release);
      return;
    }
  }
}

void unregister_live_carrier(uintptr_t base) noexcept {
  if (base == 0U) return;
  arena::LockGuard<arena::InternalMutex> lock(g_carrier_registry_mutex);
  const size_t limit = g_live_carrier_limit.load(std::memory_order_relaxed);
  for (size_t i = 0U; i < limit && i < kMaxLiveCarriers; ++i) {
    if (g_live_carriers[i].base.load(std::memory_order_relaxed) == base) {
      g_live_carriers[i].base.store(0U, std::memory_order_release);
      return;
    }
  }
}

[[nodiscard]] bool matches_live_carrier_range(uintptr_t start, uintptr_t end) noexcept {
  const size_t limit = g_live_carrier_limit.load(std::memory_order_acquire);
  for (size_t i = 0U; i < limit && i < kMaxLiveCarriers; ++i) {
    const uintptr_t base = g_live_carriers[i].base.load(std::memory_order_acquire);
    if (base == 0U) continue;
    const size_t span = g_live_carriers[i].span.load(std::memory_order_relaxed);
    if (g_live_carriers[i].base.load(std::memory_order_acquire) != base || span == 0U) continue;
    const uintptr_t seg_end = span <= UINTPTR_MAX - base ? base + span : UINTPTR_MAX;
    if (start < seg_end && base < end) return true;
  }
  return false;
}

class ScopedMonitorBypass {
 public:
  ScopedMonitorBypass() noexcept { yukiihook::detail::symbol_monitor_bypass_enter(); }
  ~ScopedMonitorBypass() { yukiihook::detail::symbol_monitor_bypass_leave(); }
  ScopedMonitorBypass(const ScopedMonitorBypass&) = delete;
  ScopedMonitorBypass& operator=(const ScopedMonitorBypass&) = delete;
};

int close_carrier_module(void* module) noexcept {
  if (module == nullptr) return 0;
  ScopedMonitorBypass bypass;
#if YUKIIHOOK_ENABLE_SYMBOL_HOOK
  return yukiihook::detail::symbol_native_source_pin_close(module);
#else
  return dlclose(module);
#endif
}

void query_carrier_naming(bool* stealth_out, char (&prefix_out)[32]) noexcept {
  prefix_out[0] = '\0';
  yukiihook_c_pool_policy pol{};
  pol.struct_size = sizeof(pol);
  if (yukiihook::get_pool_policy_internal(&pol) != YUKIIHOOK_C_SUCCESS) {
    *stealth_out = false;
    return;
  }
  const bool stealth =
      pol.name_vmas == 0U || pol.mapping_mode == YUKIIHOOK_C_POOL_MAP_MEMFD_STEALTH;
  *stealth_out = stealth;
  if (!stealth && pol.vma_name[0] != '\0') {
    std::memcpy(prefix_out, pol.vma_name, sizeof(prefix_out));
    prefix_out[sizeof(prefix_out) - 1U] = '\0';
  }
}

struct OwnedFd {
  int value;
  explicit OwnedFd(int fd) noexcept : value(fd) {}
  ~OwnedFd() {
    if (value >= 0) (void)close(value);
  }
};

bool empty(const Reservation& reservation) noexcept {
  return reservation.state == ReservationState::kEmpty && reservation.address == 0;
}
bool empty(const Lease& lease) noexcept {
  return lease.module == nullptr && lease.backing_fd == -1 && lease.address == 0 &&
         lease.entry == nullptr && !lease.reservation_may_remain && !lease.loader_owned &&
         lease.caller_span == 0U;
}
bool overlaps(const void* first, size_t first_size, const void* second,
              size_t second_size) noexcept {
  const auto a = reinterpret_cast<uintptr_t>(first);
  const auto b = reinterpret_cast<uintptr_t>(second);
  if (first_size == 0U || second_size == 0U) return false;
  return a > UINTPTR_MAX - first_size || b > UINTPTR_MAX - second_size ||
         (a < b + second_size && b < a + first_size);
}
bool native_endbr(const uint8_t* code, size_t size) noexcept {
  return code != nullptr && size >= 4U && code[0] == 0xf3 && code[1] == 0x0f && code[2] == 0x1e &&
#if defined(__x86_64__)
         code[3] == 0xfa;
#else
         code[3] == 0xfb;
#endif
}
bool valid_base(uintptr_t address) noexcept {
  const long page = sysconf(_SC_PAGESIZE);
  return page > 0 && static_cast<uintptr_t>(page) <= kAlignment &&
         kAlignment % static_cast<uintptr_t>(page) == 0 && address != 0 &&
         (address & (kAlignment - 1U)) == 0 && address <= UINTPTR_MAX - kReservationSize;
}
void clear(Reservation& reservation) noexcept {
  reservation.address = 0;
  reservation.state = ReservationState::kEmpty;
}
bool fresh_file(int fd) noexcept {
  raw_sys::RawFileIdentity stat_buffer{};
  const int flags = fcntl(fd, F_GETFL);
  return flags >= 0 && (flags & O_ACCMODE) == O_RDWR &&
         raw_sys::sys_fstat_identity(fd, &stat_buffer) && stat_buffer.is_reg &&
         stat_buffer.size == 0ULL && stat_buffer.nlink == 0ULL;
}
bool adopt_cloexec(int fd) noexcept {
  const int flags = fcntl(fd, F_GETFD);
  return flags >= 0 && ((flags & FD_CLOEXEC) != 0 || fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == 0);
}
bool write_all(int fd, const uint8_t* bytes, size_t length) noexcept {
  size_t offset = 0;
  while (offset < length) {
    const ssize_t count = pwrite(fd, bytes + offset, length - offset, static_cast<off_t>(offset));
    if (count < 0 && errno == EINTR) continue;
    if (count <= 0) return false;
    offset += static_cast<size_t>(count);
  }
  return true;
}
int create_backing() noexcept {
#if defined(SYS_memfd_create)
  bool stealth = false;
  char prefix[32]{};
  query_carrier_naming(&stealth, prefix);
#if YUKIIHOOK_ENABLE_VMA_NAMING
  const char* fd_name =
      stealth ? ""
              : (prefix[0] != '\0' && std::strcmp(prefix, "yukiihook") != 0 ? prefix
                                                                            : "yukiihook-carrier");
#else
  const char* fd_name = (!stealth && prefix[0] != '\0') ? prefix : "";
#endif
  return static_cast<int>(syscall(SYS_memfd_create, fd_name, MFD_CLOEXEC | MFD_ALLOW_SEALING));
#else
  return -1;
#endif
}
bool immutable_file(OwnedFd& fd, bool default_backing) noexcept {
  const int seals = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
  if (fcntl(fd.value, F_ADD_SEALS, seals) == 0) return true;
  if (default_backing) return false;
  // An exclusively owned unlinked regular file cannot be reopened by name.
  // Drop the final writable FD after acquiring a read-only loader handle.
  char path[64]{};
  const int length = std::snprintf(path, sizeof(path), "/proc/self/fd/%d", fd.value);
  if (length <= 0 || static_cast<size_t>(length) >= sizeof(path)) return false;
  const int readonly = open(path, O_RDONLY | O_CLOEXEC);
  if (readonly < 0) return false;
  (void)close(fd.value);
  fd.value = readonly;
  return true;
}

Error prepare_file(const image::Spec& input, uintptr_t preferred, OwnedFd& fd, char (&name)[96],
                   bool seal = true) noexcept {
  const bool default_backing = fd.value == -1;
  if (default_backing) fd.value = create_backing();
  if (fd.value < 0 || !fresh_file(fd.value) || !adopt_cloexec(fd.value))
    return Error::kBackingUnavailable;
  uint64_t identity = next_identity.load(std::memory_order_relaxed);
  for (;;) {
    if (identity == UINT64_MAX) return Error::kBackingUnavailable;
    if (next_identity.compare_exchange_weak(identity, identity + 1U, std::memory_order_relaxed))
      break;
  }
  bool stealth = false;
  char prefix[32]{};
  query_carrier_naming(&stealth, prefix);
  int name_size = 0;
#if !YUKIIHOOK_ENABLE_VMA_NAMING
  if (stealth || prefix[0] == '\0') {
#else
  if (stealth) {
#endif
    name_size = std::snprintf(name, sizeof(name), "lib_tr_%lu_%llu.so",
                              static_cast<unsigned long>(getpid()),
                              static_cast<unsigned long long>(identity));
#if YUKIIHOOK_ENABLE_VMA_NAMING
  } else if (prefix[0] != '\0' && std::strcmp(prefix, "yukiihook") != 0) {
#else
  } else if (prefix[0] != '\0') {
#endif
    char safe_prefix[25]{};
    size_t out_i = 0U;
    for (size_t i = 0U; i < 24U && prefix[i] != '\0'; ++i) {
      const char ch = prefix[i];
      const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                      (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.';
      safe_prefix[out_i++] = ok ? ch : '_';
    }
    safe_prefix[out_i] = '\0';
    name_size = std::snprintf(name, sizeof(name), "lib%s_%lu_%llu.so", safe_prefix,
                              static_cast<unsigned long>(getpid()),
                              static_cast<unsigned long long>(identity));
#if YUKIIHOOK_ENABLE_VMA_NAMING
  } else {
    name_size = std::snprintf(name, sizeof(name), "libyukiihook_carrier_%lu_%llu.so",
                              static_cast<unsigned long>(getpid()),
                              static_cast<unsigned long long>(identity));
#endif
  }
  if (name_size <= 0 || static_cast<size_t>(name_size) >= sizeof(name))
    return Error::kInvalidArgument;
  image::Spec spec = input;
  spec.preferred_address = preferred;
  spec.soname = name;
  spec.soname_size = static_cast<size_t>(name_size);
  void* buffer =
      mmap(nullptr, image::kImageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (buffer == MAP_FAILED) return Error::kBackingUnavailable;
  size_t size = 0U;
#if defined(__x86_64__)
  const auto built =
      image::build_x64(spec, static_cast<uint8_t*>(buffer), image::kImageSize, &size);
#else
  const auto built =
      image::build_x86(spec, static_cast<uint8_t*>(buffer), image::kImageSize, &size);
#endif
  const bool written = built == image::Error::kNone &&
                       ftruncate(fd.value, static_cast<off_t>(size)) == 0 &&
                       write_all(fd.value, static_cast<const uint8_t*>(buffer), size);
  (void)munmap(buffer, image::kImageSize);
  if (built != image::Error::kNone) return Error::kInvalidImage;
  return written && (!seal || immutable_file(fd, default_backing)) ? Error::kNone
                                                                   : Error::kBackingUnavailable;
}

struct LoadedIdentity {
  static constexpr size_t kHeaders = 16U;
  ElfW(Ehdr) header {};
  ElfW(Phdr) phdrs[kHeaders] {};
  raw_sys::RawFileIdentity file{};
  uintptr_t base = 0U;
  uintptr_t preferred = 0U;
  bool found = false;
};

bool read_exact(int fd, void* output, size_t size, off_t offset) noexcept {
  auto* bytes = static_cast<uint8_t*>(output);
  size_t done = 0U;
  while (done != size) {
    const ssize_t count = pread(fd, bytes + done, size - done, offset + static_cast<off_t>(done));
    if (count < 0 && errno == EINTR) continue;
    if (count <= 0) return false;
    done += static_cast<size_t>(count);
  }
  return true;
}

bool read_identity(int fd, LoadedIdentity& identity) noexcept {
  if (!raw_sys::sys_fstat_identity(fd, &identity.file) || !identity.file.is_reg ||
      !read_exact(fd, &identity.header, sizeof(identity.header), 0))
    return false;
  const auto& h = identity.header;
  return h.e_phentsize == sizeof(ElfW(Phdr)) && h.e_phnum != 0U &&
         h.e_phnum <= LoadedIdentity::kHeaders && h.e_phoff <= image::kSegmentSize &&
         size_t{h.e_phnum} * sizeof(ElfW(Phdr)) <= image::kSegmentSize - h.e_phoff &&
         read_exact(fd, identity.phdrs, size_t{h.e_phnum} * sizeof(ElfW(Phdr)),
                    static_cast<off_t>(h.e_phoff));
}

int match_loaded_image(dl_phdr_info* info, size_t, void* opaque) noexcept {
  auto& identity = *static_cast<LoadedIdentity*>(opaque);
  const uintptr_t expected_bias = identity.base - identity.preferred;
  if (info == nullptr || info->dlpi_addr != expected_bias || info->dlpi_phdr == nullptr ||
      reinterpret_cast<uintptr_t>(info->dlpi_phdr) != identity.base + identity.header.e_phoff)
    return 0;
  // Only immutable local/file snapshots and the iterator-protected PHDR bytes
  // are read here. File and VMA operations run after leaving this callback.
  identity.found = info->dlpi_phnum == identity.header.e_phnum &&
                   std::memcmp(info->dlpi_phdr, identity.phdrs,
                               size_t{identity.header.e_phnum} * sizeof(ElfW(Phdr))) == 0;
  return 1;
}

int contains_image(dl_phdr_info* info, size_t, void* opaque) noexcept {
  const auto base = *static_cast<const uintptr_t*>(opaque);
  return info != nullptr && info->dlpi_addr == base ? 1 : 0;
}

bool matches_file_range(const LoadedIdentity& identity, uintptr_t address, size_t size,
                        uint64_t offset, int permissions) noexcept {
  if (address > UINTPTR_MAX - size) return false;
  const uintptr_t end = address + size;
  // Each carrier LOAD spans at most four supported runtime pages. Keep the
  // walk bounded even if concurrent VMA changes make this snapshot unusable.
  for (unsigned i = 0U; address < end && i < 16U; ++i) {
    bounds_detail::ParsedVma vma{};
    if (!bounds_detail::query_covering_vma(address, &vma) || vma.begin > address ||
        vma.end <= address || (vma.prot & permissions) != permissions ||
        (vma.prot & PROT_WRITE) != 0 || vma.inode == 0U || vma.inode != identity.file.ino ||
        vma.dev_major != identity.file.dev_major || vma.dev_minor != identity.file.dev_minor ||
        address - vma.begin > UINT64_MAX - vma.offset ||
        vma.offset + (address - vma.begin) != offset)
      return false;
    const uintptr_t next = vma.end < end ? vma.end : end;
    offset += next - address;
    address = next;
  }
  return address == end;
}

bool verify_loaded_image(void* entry, const image::Spec& input, LoadedIdentity& identity) noexcept {
  Dl_info actual{};
  const uintptr_t entry_offset = image::kTextOffset + input.entry_offset;
  const uintptr_t entry_addr = reinterpret_cast<uintptr_t>(entry);
  if (entry == nullptr || entry_addr < entry_offset || dladdr(entry, &actual) == 0) return false;
  identity.base = entry_addr - entry_offset;
  const uintptr_t fbase = reinterpret_cast<uintptr_t>(actual.dli_fbase);
  const long page = sysconf(_SC_PAGESIZE);
  if (page <= 0 || static_cast<uintptr_t>(page) > kAlignment ||
      kAlignment % static_cast<uintptr_t>(page) != 0U || identity.base == 0U ||
      identity.base % static_cast<uintptr_t>(page) != 0U ||
      identity.base > UINTPTR_MAX - image::kMappedSize ||
      (fbase != identity.base && fbase != identity.base - identity.preferred))
    return false;
  (void)system_phdr::iterate(match_loaded_image, &identity);
  if (!identity.found) return false;
  unsigned loads = 0U;
  for (size_t i = 0U; i < identity.header.e_phnum; ++i) {
    const auto& p = identity.phdrs[i];
    if (p.p_type != PT_LOAD) continue;
    if (p.p_vaddr < identity.preferred) return false;
    const uintptr_t rel_vaddr = static_cast<uintptr_t>(p.p_vaddr) - identity.preferred;
    if (rel_vaddr >= image::kMappedSize || p.p_offset >= image::kMappedSize || p.p_memsz == 0U ||
        p.p_filesz > image::kMappedSize - p.p_offset ||
        p.p_memsz > image::kMappedSize - rel_vaddr || p.p_filesz != p.p_memsz ||
        !matches_file_range(identity, identity.base + rel_vaddr, static_cast<size_t>(p.p_memsz),
                            p.p_offset, PROT_READ | ((p.p_flags & PF_X) != 0U ? PROT_EXEC : 0)))
      return false;
    ++loads;
  }
  return loads == 3U;
}
}  // namespace

Error reserve_at(uintptr_t address, Reservation* output) noexcept {
  if (output == nullptr || !empty(*output) || !valid_base(address)) return Error::kInvalidArgument;
  // A hint never replaces another mapping, including on kernels predating
  // MAP_FIXED_NOREPLACE. Verify the returned address before retaining it.
  void* mapping = mmap(reinterpret_cast<void*>(address), kReservationSize, PROT_NONE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (mapping == MAP_FAILED) return Error::kNoMapping;
  if (reinterpret_cast<uintptr_t>(mapping) != address) {
    (void)munmap(mapping, kReservationSize);
    return Error::kNoMapping;
  }
  output->address = address;
  output->state = ReservationState::kReserved;
  return Error::kNone;
}

Error reserve_near(uintptr_t low, uintptr_t high, uintptr_t hint, Reservation* output) noexcept {
  if (output == nullptr || !empty(*output) || low >= high || high - low < kReservationSize ||
      low > UINTPTR_MAX - (kAlignment - 1U))
    return Error::kInvalidArgument;
  const uintptr_t first = (low + kAlignment - 1U) & ~(kAlignment - 1U);
  const uintptr_t last = (high - kReservationSize) & ~(kAlignment - 1U);
  if (first == 0 || first > last) return Error::kInvalidArgument;
  uintptr_t center = hint & ~(kAlignment - 1U);
  if (center < first) center = first;
  if (center > last) center = last;
  // Bounded management search. Reserve both the nearby dense candidates and
  // larger gaps, never overwriting an existing executable or anonymous mapping.
  for (unsigned i = 0; i < kCandidates; ++i) {
    const uintptr_t delta =
        i < 16U ? uintptr_t{i / 2U} * kAlignment : uintptr_t{(i - 16U) / 2U + 1U} * 0x02000000U;
    uintptr_t candidate;
    if ((i & 1U) == 0) {
      if (delta > last - center) continue;
      candidate = center + delta;
    } else {
      if (delta > center - first) continue;
      candidate = center - delta;
    }
    if (reserve_at(candidate, output) == Error::kNone) return Error::kNone;
  }
  // Fixed probes can all collide with sparse retained padding in a narrow
  // window. Maps only guides the search; the non-replacing mmap acquires each
  // candidate, so a concurrent occupant never becomes ours to overwrite.
  bounds_detail::RawProcReader reader("/proc/self/maps");
  if (!reader.valid()) return Error::kNoMapping;
  unsigned attempts = 0U;
  auto try_gap = [&](uintptr_t begin, uintptr_t end) noexcept {
    if (begin > UINTPTR_MAX - (kAlignment - 1U) || end <= begin || end - begin < kReservationSize)
      return false;
    const uintptr_t gap_first = (begin + kAlignment - 1U) & ~(kAlignment - 1U);
    const uintptr_t gap_last = (end - kReservationSize) & ~(kAlignment - 1U);
    if (gap_first > gap_last) return false;
    uintptr_t preferred = center;
    if (preferred < gap_first) preferred = gap_first;
    if (preferred > gap_last) preferred = gap_last;
    const uintptr_t candidates[] = {preferred, gap_first, gap_last};
    for (unsigned i = 0U; i < 3U && attempts < kCandidates; ++i) {
      if ((i != 0U && candidates[i] == preferred) || (i == 2U && candidates[i] == gap_first))
        continue;
      ++attempts;
      if (reserve_at(candidates[i], output) == Error::kNone) return true;
    }
    return false;
  };
  uintptr_t cursor = first;
  char line[512]{};
  constexpr unsigned kMaxMapLines = 65536U;
  for (unsigned i = 0U;
       i < kMaxMapLines && attempts < kCandidates && reader.next_line(line, sizeof(line)); ++i) {
    uintptr_t begin = 0U, end = 0U;
    if (!bounds_detail::parse_hex_range(line, &begin, &end, nullptr) || end <= cursor) continue;
    if (begin >= high) break;
    if (begin > cursor && try_gap(cursor, begin)) return Error::kNone;
    if (end >= high) return Error::kNoMapping;
    if (end > cursor) cursor = end;
  }
  if (cursor < high && try_gap(cursor, high)) return Error::kNone;
  return Error::kNoMapping;
}

Error cancel(Reservation* reservation) noexcept {
  if (reservation == nullptr) return Error::kInvalidArgument;
  if (empty(*reservation)) return Error::kNone;
  if (reservation->state == ReservationState::kLoaderIndeterminate)
    return Error::kOwnershipIndeterminate;
  if (reservation->state != ReservationState::kReserved || !valid_base(reservation->address))
    return Error::kInvalidArgument;
  if (munmap(reinterpret_cast<void*>(reservation->address), kReservationSize) != 0)
    return Error::kNoMapping;
  clear(*reservation);
  return Error::kNone;
}

Error load(Reservation* reservation, const image::Spec& input, Lease* output,
           int owned_backing_fd) noexcept {
  OwnedFd fd{owned_backing_fd};
  if (reservation == nullptr || output == nullptr || !empty(*output) ||
      reservation->state != ReservationState::kReserved || !valid_base(reservation->address) ||
      owned_backing_fd < -1)
    return Error::kInvalidArgument;
  char name[96]{};
  const auto prepared = prepare_file(input, reservation->address, fd, name);
  if (prepared != Error::kNone) return prepared;
  const uintptr_t expected = reservation->address;
  void* module;
#if defined(__ANDROID__)
  android_dlextinfo info{};
  info.flags = ANDROID_DLEXT_RESERVED_ADDRESS | ANDROID_DLEXT_USE_LIBRARY_FD;
  info.reserved_addr = reinterpret_cast<void*>(expected);
  info.reserved_size = kReservationSize;
  info.library_fd = fd.value;
  // Crossing this call loses portable knowledge of failed-load ownership.
  reservation->state = ReservationState::kLoaderIndeterminate;
  {
    ScopedMonitorBypass bypass;
    module = android_dlopen_ext(name, RTLD_NOW | RTLD_LOCAL, &info);
  }
  if (module == nullptr) return Error::kOwnershipIndeterminate;
#else
  char path[64]{};
  const int path_size = std::snprintf(path, sizeof(path), "/proc/self/fd/%d", fd.value);
  if (path_size <= 0 || static_cast<size_t>(path_size) >= sizeof(path))
    return Error::kInvalidArgument;
  if (cancel(reservation) != Error::kNone) return Error::kNoMapping;
  {
    ScopedMonitorBypass bypass;
    module = dlopen(path, RTLD_NOW | RTLD_LOCAL);
  }
  if (module == nullptr) return Error::kLoadFailed;
#endif
  void* entry = dlsym(module, image::kEntrySymbol);
  Dl_info actual{};
  const bool matched =
      entry != nullptr &&
      entry == reinterpret_cast<void*>(expected + image::kTextOffset + input.entry_offset) &&
      dladdr(entry, &actual) != 0 && reinterpret_cast<uintptr_t>(actual.dli_fbase) == expected;
  if (!matched) {
    // Keep the acquired loader reference and its unique backing identity until
    // close succeeds. This lease has no callable entry or address authority;
    // Android's separate reservation ledger remains indeterminate.
    output->module = module;
    output->backing_fd = fd.value;
    output->loader_owned = true;
    fd.value = -1;
    const auto closed = retire_after_quiescence(output);
    if (closed != Error::kNone) return Error::kOwnershipIndeterminate;
#if defined(__ANDROID__)
    return Error::kOwnershipIndeterminate;
#else
    return Error::kAddressMismatch;
#endif
  }
  clear(*reservation);
  output->module = module;
  output->backing_fd = fd.value;
  fd.value = -1;
  output->address = expected;
  output->entry = entry;
  register_live_carrier(output->address, image::kMappedSize);
#if defined(__ANDROID__)
  output->reservation_may_remain = true;
#endif
  return Error::kNone;
}

namespace {
Error load_owned_impl(const image::Spec& input, Lease* output, int owned_backing_fd, bool seal,
                      Reservation* reserved = nullptr, uintptr_t preferred = 0U) noexcept {
  OwnedFd fd{owned_backing_fd};
  if (output == nullptr || !empty(*output) || owned_backing_fd < -1) return Error::kInvalidArgument;
  char name[96]{};
  const auto prepared = prepare_file(input, preferred, fd, name, seal);
  if (prepared != Error::kNone) return prepared;
  LoadedIdentity identity{};
  identity.preferred = preferred;
  if (!read_identity(fd.value, identity)) return Error::kBackingUnavailable;
  void* module = nullptr;
#if defined(__ANDROID__)
  android_dlextinfo info{};
  info.flags = ANDROID_DLEXT_USE_LIBRARY_FD;
  info.library_fd = fd.value;
  if (reserved != nullptr) {
    info.flags |= ANDROID_DLEXT_RESERVED_ADDRESS;
    info.reserved_addr = reinterpret_cast<void*>(reserved->address);
    info.reserved_size = kReservationSize;
    output->address = reserved->address;
    output->caller_span = kReservationSize;
    clear(*reserved);
  }
  {
    ScopedMonitorBypass bypass;
    module = android_dlopen_ext(name, RTLD_NOW | RTLD_LOCAL, &info);
  }
#else
  (void)reserved;
  char path[64]{};
  const int length = std::snprintf(path, sizeof(path), "/proc/self/fd/%d", fd.value);
  if (length <= 0 || static_cast<size_t>(length) >= sizeof(path)) return Error::kInvalidArgument;
  {
    ScopedMonitorBypass bypass;
    module = dlopen(path, RTLD_NOW | RTLD_LOCAL);
  }
#endif
  if (module == nullptr && output->caller_span == 0U) return Error::kLoadFailed;
  // Own every acquired handle before any validation which can fail. A failed
  // close leaves this non-callable ledger available for explicit cleanup.
  output->module = module;
  output->backing_fd = fd.value;
  output->loader_owned = true;
  fd.value = -1;
  if (module == nullptr) {
    const auto closed = retire_after_quiescence(output);
    return closed == Error::kNone ? Error::kLoadFailed : closed;
  }
  void* entry = dlsym(module, image::kEntrySymbol);
  if (!verify_loaded_image(entry, input, identity) ||
      (output->caller_span != 0U && identity.base != output->address)) {
    const auto closed = retire_after_quiescence(output);
    return closed == Error::kNone ? Error::kAddressMismatch : closed;
  }
  output->entry = entry;
  output->address = identity.base;
  register_live_carrier(output->address, image::kMappedSize);
  return Error::kNone;
}
}  // namespace

Error load_owned(const image::Spec& input, Lease* output, int owned_backing_fd) noexcept {
  return load_owned_impl(input, output, owned_backing_fd, true);
}

Error retire_after_quiescence(Lease* lease) noexcept {
  if (lease == nullptr) return Error::kInvalidArgument;
  if (empty(*lease)) return Error::kNone;
  if (lease->caller_span != 0U) {
    if (!lease->loader_owned || lease->reservation_may_remain ||
        lease->caller_span != kReservationSize || !valid_base(lease->address) ||
        (lease->backing_fd < 0 && lease->module != nullptr))
      return Error::kInvalidArgument;
    // API24-36 bionic never relinquishes a caller reservation. A failed close
    // retains the handle; a failed unmap retains only our mapping and FD.
    if (lease->module != nullptr && close_carrier_module(lease->module) != 0)
      return Error::kLoadFailed;
    lease->module = nullptr;
    lease->entry = nullptr;
    // A successful dlclose only drops our reference. Another source lease may
    // still borrow this image. The reservation prevents a new ordinary load at
    // this base once the final reference disappears; only then may we unmap it.
    const int registered = system_phdr::iterate(contains_image, &lease->address);
    if (registered != 0)
      return registered == 1 ? Error::kStillReferenced : Error::kOwnershipIndeterminate;
    unregister_live_carrier(lease->address);
    if (munmap(reinterpret_cast<void*>(lease->address), lease->caller_span) != 0)
      return Error::kNoMapping;
    if (lease->backing_fd >= 0) (void)close(lease->backing_fd);
    lease->backing_fd = -1;
    lease->address = 0U;
    lease->caller_span = 0U;
    lease->loader_owned = false;
    return Error::kNone;
  }
  if (lease->module == nullptr && lease->backing_fd == -1 && lease->entry == nullptr &&
      lease->reservation_may_remain && !lease->loader_owned && valid_base(lease->address))
    return Error::kOwnershipIndeterminate;
  if (lease->module == nullptr || lease->backing_fd < 0 ||
      (lease->loader_owned ? lease->reservation_may_remain
                           : !valid_base(lease->address) || lease->entry == nullptr))
    return Error::kInvalidArgument;
  // Unload first while the FD still uniquely identifies the file to the loader.
  if (close_carrier_module(lease->module) != 0) return Error::kLoadFailed;
  unregister_live_carrier(lease->address);
  (void)close(lease->backing_fd);
  lease->module = nullptr;
  lease->backing_fd = -1;
  lease->entry = nullptr;
  if (lease->reservation_may_remain) return Error::kOwnershipIndeterminate;
  lease->address = 0;
  lease->loader_owned = false;
  return Error::kNone;
}

namespace {
bool valid_staging(const image::Spec& input, StagedText* output, int owned_backing_fd) noexcept {
  if (output == nullptr || !empty(output->lease) || output->code_size != 0U ||
      output->require_seals || owned_backing_fd < -1 || input.entry_offset != 0U ||
      input.code_size < 6U || input.code_size > image::kSegmentSize ||
      overlaps(output, sizeof(*output), &input, sizeof(input)) ||
      overlaps(output, sizeof(*output), input.code, input.code_size) ||
      overlaps(output, sizeof(*output), input.eh_frame, input.eh_frame_size) ||
      input.fde_count > image::kMaxFdes ||
      overlaps(output, sizeof(*output), input.fdes, input.fde_count * sizeof(image::FdeIndex)) ||
      overlaps(output, sizeof(*output), input.language_data, input.language_data_size) ||
      !native_endbr(input.code, input.code_size) || input.code[4] != 0x0f || input.code[5] != 0x0b)
    return false;
  return true;
}

Error stage_impl(const image::Spec& input, StagedText* output, int owned_backing_fd,
                 Reservation* reserved = nullptr, uintptr_t preferred = 0U) noexcept {
  OwnedFd fd{owned_backing_fd};
  if (!valid_staging(input, output, owned_backing_fd)) return Error::kInvalidArgument;
  const int transferred = fd.value;
  fd.value = -1;
#if defined(__ANDROID__)
  const auto loaded =
      load_owned_impl(input, &output->lease, transferred, false, reserved, preferred);
#else
  const auto loaded =
      load_owned_impl(input, &output->lease, transferred, true, reserved, preferred);
#endif
  output->lease.entry = nullptr;
  if (loaded == Error::kNone) {
    output->code_size = input.code_size;
    output->require_seals = owned_backing_fd == -1;
  }
  return loaded;
}
}  // namespace

Error stage_owned(const image::Spec& input, StagedText* output, int owned_backing_fd) noexcept {
  return stage_impl(input, output, owned_backing_fd);
}

Error stage_near(const image::Spec& input, uintptr_t low, uintptr_t high, uintptr_t hint,
                 StagedText* output, int owned_backing_fd) noexcept {
  OwnedFd fd{owned_backing_fd};
  if (!valid_staging(input, output, owned_backing_fd) || high <= low ||
      high - low < kReservationSize)
    return Error::kInvalidArgument;
#if defined(__ANDROID__)
  char sdk[PROP_VALUE_MAX]{};
  const int length = __system_property_get("ro.build.version.sdk", sdk);
  // Do not infer reservation ownership from address-space snapshots. Earlier
  // loaders can unmap it, and later loader contracts need a fresh audit.
  const bool caller_owned = length == 2 && sdk[0] >= '2' && sdk[0] <= '3' && sdk[1] >= '0' &&
                            sdk[1] <= '9' && (sdk[0] - '0') * 10 + sdk[1] - '0' >= 24 &&
                            (sdk[0] - '0') * 10 + sdk[1] - '0' <= 36;
  if (caller_owned) {
    Reservation reserved;
    const auto acquired = reserve_near(low, high, hint, &reserved);
    if (acquired != Error::kNone) return acquired;
    const int transferred = fd.value;
    fd.value = -1;
    const auto staged = stage_impl(input, output, transferred, &reserved);
    if (cancel(&reserved) != Error::kNone) {
      // Loading was never entered. Preserve our failed-to-release reservation
      // even when preparation has already consumed/closed its backing FD.
      output->lease.address = reserved.address;
      output->lease.caller_span = kReservationSize;
      output->lease.loader_owned = true;
      return Error::kOwnershipIndeterminate;
    }
    return staged;
  }
  const int transferred = fd.value;
  fd.value = -1;
  return stage_owned(input, output, transferred);
#else
  Reservation reserved;
  uintptr_t preferred = 0U;
  if (reserve_near(low, high, hint, &reserved) == Error::kNone) {
    preferred = reserved.address;
    if (cancel(&reserved) != Error::kNone) return Error::kNoMapping;
  }
  const int transferred = fd.value;
  fd.value = -1;
  return stage_impl(input, output, transferred, nullptr, preferred);
#endif
}

Error finalize_text(StagedText* staged, const uint8_t* code, size_t size) noexcept {
  if (staged == nullptr || staged->code_size != size || size < 6U || size > image::kSegmentSize ||
      staged->lease.module == nullptr || staged->lease.backing_fd < 0 ||
      !staged->lease.loader_owned || staged->lease.reservation_may_remain ||
      staged->lease.entry != nullptr || staged->lease.address == 0U ||
      staged->lease.address > UINTPTR_MAX - image::kMappedSize ||
      overlaps(code, size, staged, sizeof(*staged)) ||
      overlaps(code, size, reinterpret_cast<void*>(staged->lease.address), image::kMappedSize) ||
      !native_endbr(code, size))
    return Error::kInvalidArgument;
  const uintptr_t text = staged->lease.address + image::kTextOffset;
  void* destination = reinterpret_cast<void*>(text);
#if defined(__ANDROID__)
  // All LOADs are private, with no text relocations or other writable aliases.
  // Keep the mapping RX while filling the unpublished file-backed code. Verify
  // the actual view before publication rather than assuming MAP_PRIVATE reflects
  // file writes. The only writable FD is dropped or sealed before publication.
  size_t done = 0U;
  while (done != size) {
    const ssize_t written =
        pwrite(staged->lease.backing_fd, code + done, size - done,
               static_cast<off_t>(image::kTextOffset) + static_cast<off_t>(done));
    if (written < 0 && errno == EINTR) continue;
    if (written <= 0) return Error::kBackingUnavailable;
    done += static_cast<size_t>(written);
  }
  OwnedFd fd{staged->lease.backing_fd};
  const bool sealed = immutable_file(fd, staged->require_seals);
  staged->lease.backing_fd = fd.value;
  fd.value = -1;
  if (!sealed) return Error::kBackingUnavailable;
  if (std::memcmp(destination, code, size) != 0) return Error::kProtectionFailed;
#else
  // The verified loader image owns all supported runtime pages in this text
  // segment. No source, metadata or adjacent loader mapping is made writable.
  if (mprotect(destination, image::kSegmentSize, PROT_READ | PROT_WRITE) != 0)
    return Error::kProtectionFailed;
  std::memcpy(destination, code, size);
  if (mprotect(destination, image::kSegmentSize, PROT_READ | PROT_EXEC) != 0)
    return Error::kProtectionFailed;
#endif
  if (!raw_sys::raw_flush_icache_range(text, text + size)) return Error::kCacheSyncFailed;
  staged->lease.entry = destination;
  return Error::kNone;
}

Error retire_staged_after_quiescence(StagedText* staged) noexcept {
  if (staged == nullptr) return Error::kInvalidArgument;
  const auto retired = retire_after_quiescence(&staged->lease);
  if (retired == Error::kNone) {
    staged->code_size = 0U;
    staged->require_seals = false;
  }
  return retired;
}

bool contains_address_range(uintptr_t addr, size_t len) noexcept {
  if (len == 0U) return false;
  const uintptr_t end = len <= UINTPTR_MAX - addr ? addr + len : UINTPTR_MAX;
  return matches_live_carrier_range(addr, end);
}

bool is_carrier_phdr_image(uintptr_t load_bias, const void* raw_phdrs, size_t phnum) noexcept {
  if (raw_phdrs == nullptr || phnum == 0U) return false;
  const uintptr_t phdr_addr = reinterpret_cast<uintptr_t>(raw_phdrs);
  if (matches_live_carrier_range(phdr_addr,
                                 phdr_addr < UINTPTR_MAX ? phdr_addr + 1U : UINTPTR_MAX)) {
    return true;
  }
  if (phnum > 16U) return false;
  ElfW(Phdr) phdrs[16]{};
  if (!sig_guard::safe_read_bytes(phdr_addr, phdrs, phnum * sizeof(ElfW(Phdr)))) return false;
  for (size_t i = 0U; i < phnum; ++i) {
    if (phdrs[i].p_type != PT_LOAD || phdrs[i].p_memsz == 0U) continue;
    const uintptr_t first_seg = load_bias + static_cast<uintptr_t>(phdrs[i].p_vaddr);
    if (matches_live_carrier_range(first_seg,
                                   first_seg < UINTPTR_MAX ? first_seg + 1U : UINTPTR_MAX)) {
      return true;
    }
    break;
  }
  // Recognize the exact 10-PHDR x64_elf_image layout so concurrent peer threads
  // skip in-flight dlopen/dlclose carriers before/after registry transitions.
  if (phnum != 10U) return false;
  if (phdrs[0].p_type != PT_PHDR || phdrs[0].p_offset != sizeof(ElfW(Ehdr)) ||
      phdrs[0].p_filesz != 10U * sizeof(ElfW(Phdr)))
    return false;
  if (phdrs[1].p_type != PT_LOAD || phdrs[1].p_offset != 0U ||
      phdrs[1].p_filesz != image::kSegmentSize || phdrs[1].p_memsz != image::kSegmentSize ||
      phdrs[1].p_flags != (PF_R | PF_W))
    return false;
  if (phdrs[2].p_type != PT_LOAD || phdrs[2].p_offset != image::kTextOffset ||
      phdrs[2].p_vaddr != phdrs[1].p_vaddr + image::kTextOffset ||
      phdrs[2].p_filesz != image::kSegmentSize || phdrs[2].p_memsz != image::kSegmentSize ||
      phdrs[2].p_flags != (PF_R | PF_X))
    return false;
  if (phdrs[3].p_type != PT_LOAD || phdrs[3].p_offset != image::kUnwindOffset ||
      phdrs[3].p_vaddr != phdrs[1].p_vaddr + image::kUnwindOffset ||
      phdrs[3].p_filesz != image::kSegmentSize || phdrs[3].p_memsz != image::kSegmentSize ||
      phdrs[3].p_flags != PF_R)
    return false;
  if (phdrs[4].p_type != PT_DYNAMIC || phdrs[4].p_offset != 0x400U ||
      phdrs[4].p_vaddr != phdrs[1].p_vaddr + 0x400U)
    return false;
  if (phdrs[5].p_type != PT_GNU_EH_FRAME || phdrs[6].p_type != PT_GNU_RELRO ||
      phdrs[7].p_type != PT_GNU_STACK || phdrs[8].p_type != PT_NOTE ||
      phdrs[9].p_type != 0x6474e553U)
    return false;
  const uintptr_t actual_base = load_bias + static_cast<uintptr_t>(phdrs[1].p_vaddr);
  if (actual_base == 0U || actual_base > UINTPTR_MAX - 0x601U - sizeof(image::kEntrySymbol))
    return false;
  return sig_guard::safe_bytes_equal(actual_base + 0x601U, image::kEntrySymbol,
                                     sizeof(image::kEntrySymbol));
}

void sanitize_after_fork_child() noexcept { g_carrier_registry_mutex.reset_after_fork(); }
}  // namespace yukiihook::x64_carrier

#else

#include <unistd.h>
namespace yukiihook::x64_carrier {
Error reserve_at(uintptr_t, Reservation*) noexcept { return Error::kUnsupported; }
Error reserve_near(uintptr_t, uintptr_t, uintptr_t, Reservation*) noexcept {
  return Error::kUnsupported;
}
Error cancel(Reservation*) noexcept { return Error::kUnsupported; }
Error load(Reservation*, const elf_image::Spec&, Lease*, int owned_backing_fd) noexcept {
  if (owned_backing_fd >= 0) (void)close(owned_backing_fd);
  return Error::kUnsupported;
}
Error load_owned(const elf_image::Spec&, Lease*, int owned_backing_fd) noexcept {
  if (owned_backing_fd >= 0) (void)close(owned_backing_fd);
  return Error::kUnsupported;
}
Error stage_owned(const elf_image::Spec&, StagedText*, int owned_backing_fd) noexcept {
  if (owned_backing_fd >= 0) (void)close(owned_backing_fd);
  return Error::kUnsupported;
}
Error stage_near(const elf_image::Spec&, uintptr_t, uintptr_t, uintptr_t, StagedText*,
                 int owned_backing_fd) noexcept {
  if (owned_backing_fd >= 0) (void)close(owned_backing_fd);
  return Error::kUnsupported;
}
Error finalize_text(StagedText*, const uint8_t*, size_t) noexcept { return Error::kUnsupported; }
Error retire_staged_after_quiescence(StagedText*) noexcept { return Error::kUnsupported; }
Error retire_after_quiescence(Lease*) noexcept { return Error::kUnsupported; }
bool contains_address_range(uintptr_t, size_t) noexcept { return false; }
bool is_carrier_phdr_image(uintptr_t, const void*, size_t) noexcept { return false; }
void sanitize_after_fork_child() noexcept {}
}  // namespace yukiihook::x64_carrier
#endif
