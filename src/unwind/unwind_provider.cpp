// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/unwind_provider.hpp"

#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))

#include <dlfcn.h>
#include <link.h>
#include <sys/auxv.h>
#include <sys/mman.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <type_traits>
#include <utility>

#include "internal/raw_sys.hpp"
#include "internal/symbol_hook.hpp"
#include "internal/system_phdr.hpp"
#include "internal/x64_source.hpp"
#include "yukiihook.h"

#pragma GCC visibility push(hidden)

namespace yukiihook::detail {
namespace {
constexpr size_t kProviderCapacity = 32U;
constexpr size_t kTextCapacity = 8U;
constexpr uint64_t kLive = 2U;
constexpr size_t kDiscoveryPhdrCapacity = 64U;

[[nodiscard]] uint64_t splitmix64(uint64_t x) noexcept {
  x += 0x9e3779b97f4a7c15ULL;
  x = (x ^ (x >> 30U)) * 0xbf58476d1ce4e5b9ULL;
  x = (x ^ (x >> 27U)) * 0x94d049bb133111ebULL;
  return x ^ (x >> 31U);
}

struct TextRange {
  uintptr_t begin;
  uintptr_t end;
};
struct Descriptor {
  alignas(8) uint64_t state;
  UnwindProviderApi api;
  uintptr_t module_base;
  void* retained_handle;
  TextRange text[kTextCapacity];
  size_t text_count;
};
Descriptor providers[kProviderCapacity];
alignas(8) uint64_t writer_state;
alignas(4) uint32_t writer_seq;
bool primary_ready;

struct LoaderSnapshot {
  uint64_t image_count = 0U;
  uint64_t base_sum = 0U;
  uint64_t base_xor = 0U;
  uint64_t dlpi_adds = 0U;
  uint64_t dlpi_subs = 0U;
  bool have_counters = false;
  bool valid = false;
};

template <typename T, typename = void>
struct HasDlpiCounters : std::false_type {};

template <typename T>
struct HasDlpiCounters<T, std::void_t<decltype(std::declval<const T*>()->dlpi_adds),
                                      decltype(std::declval<const T*>()->dlpi_subs)>>
    : std::true_type {};

template <typename InfoT>
void extract_dlpi_counters(const InfoT* info, size_t size, LoaderSnapshot* snap) noexcept {
  if constexpr (HasDlpiCounters<InfoT>::value) {
    if (size >= offsetof(InfoT, dlpi_subs) + sizeof(info->dlpi_subs)) {
      const auto adds = static_cast<uint64_t>(info->dlpi_adds);
      const auto subs = static_cast<uint64_t>(info->dlpi_subs);
      if (!snap->have_counters || adds > snap->dlpi_adds) snap->dlpi_adds = adds;
      if (!snap->have_counters || subs > snap->dlpi_subs) snap->dlpi_subs = subs;
      snap->have_counters = true;
    }
  } else {
    (void)info;
    (void)size;
    (void)snap;
  }
}

int collect_loader_snapshot(dl_phdr_info* info, size_t size, void* data) noexcept {
  auto* snap = static_cast<LoaderSnapshot*>(data);
  if (info == nullptr || snap == nullptr) return 0;
  ++snap->image_count;
  uint64_t h = splitmix64(static_cast<uint64_t>(info->dlpi_addr) ^ 0xa0761d6478bd642fULL);
  h = splitmix64(h ^ static_cast<uint64_t>(reinterpret_cast<uintptr_t>(info->dlpi_phdr)));
  h = splitmix64(h ^ static_cast<uint64_t>(info->dlpi_phnum));
  uint64_t name_hash = 14695981039346656037ULL;
  if (info->dlpi_name != nullptr) {
    for (size_t i = 0U; i < 1024U && info->dlpi_name[i] != '\0'; ++i) {
      name_hash ^= static_cast<uint8_t>(info->dlpi_name[i]);
      name_hash *= 1099511628211ULL;
    }
  } else {
    name_hash ^= 0xffULL;
  }
  h = splitmix64(h ^ name_hash);
  if (info->dlpi_phdr != nullptr) {
    const size_t ph_count =
        info->dlpi_phnum < kDiscoveryPhdrCapacity ? info->dlpi_phnum : kDiscoveryPhdrCapacity;
    for (size_t i = 0U; i != ph_count; ++i) {
      const auto& ph = info->dlpi_phdr[i];
      const uint64_t type_flags =
          (static_cast<uint64_t>(ph.p_type) << 32U) | static_cast<uint64_t>(ph.p_flags);
      h = splitmix64(h ^ type_flags);
      h = splitmix64(h ^ static_cast<uint64_t>(ph.p_vaddr));
      h = splitmix64(h ^ static_cast<uint64_t>(ph.p_memsz));
      h = splitmix64(h ^ static_cast<uint64_t>(ph.p_offset));
      h = splitmix64(h ^ static_cast<uint64_t>(ph.p_filesz));
      h = splitmix64(h ^ static_cast<uint64_t>(ph.p_align));
    }
  }
  snap->base_sum += h * 0x9e3779b97f4a7c15ULL;
  snap->base_xor ^= splitmix64(h ^ 0x517cc1b727220a95ULL);
  extract_dlpi_counters(info, size, snap);
  return 0;
}

void capture_loader_snapshot(LoaderSnapshot* out) noexcept {
  if (out == nullptr) return;
  *out = {};
  out->valid = system_phdr::iterate(collect_loader_snapshot, out) == 0;
}

[[nodiscard]] bool snapshots_equal(const LoaderSnapshot& a, const LoaderSnapshot& b) noexcept {
  if (!a.valid || !b.valid) return false;
  if (a.image_count != b.image_count || a.base_sum != b.base_sum || a.base_xor != b.base_xor ||
      a.have_counters != b.have_counters) {
    return false;
  }
  return !a.have_counters || (a.dlpi_adds == b.dlpi_adds && a.dlpi_subs == b.dlpi_subs);
}

alignas(4) uint32_t scanned_snapshot_seq;
uint32_t scanned_snapshot_words[11];

[[nodiscard]] LoaderSnapshot unpack_loader_snapshot(const uint32_t (&w)[11]) noexcept {
  LoaderSnapshot snap{};
  snap.image_count = static_cast<uint64_t>(w[0]) | (static_cast<uint64_t>(w[1]) << 32U);
  snap.base_sum = static_cast<uint64_t>(w[2]) | (static_cast<uint64_t>(w[3]) << 32U);
  snap.base_xor = static_cast<uint64_t>(w[4]) | (static_cast<uint64_t>(w[5]) << 32U);
  snap.dlpi_adds = static_cast<uint64_t>(w[6]) | (static_cast<uint64_t>(w[7]) << 32U);
  snap.dlpi_subs = static_cast<uint64_t>(w[8]) | (static_cast<uint64_t>(w[9]) << 32U);
  snap.valid = (w[10] & 1U) != 0U;
  snap.have_counters = (w[10] & 2U) != 0U;
  return snap;
}

void publish_scanned_snapshot(const LoaderSnapshot& snap) noexcept {
  const uint32_t seq = __atomic_load_n(&scanned_snapshot_seq, __ATOMIC_RELAXED);
  __atomic_store_n(&scanned_snapshot_seq, seq + 1U, __ATOMIC_RELEASE);
  const uint32_t w[11] = {
      static_cast<uint32_t>(snap.image_count),
      static_cast<uint32_t>(snap.image_count >> 32U),
      static_cast<uint32_t>(snap.base_sum),
      static_cast<uint32_t>(snap.base_sum >> 32U),
      static_cast<uint32_t>(snap.base_xor),
      static_cast<uint32_t>(snap.base_xor >> 32U),
      static_cast<uint32_t>(snap.dlpi_adds),
      static_cast<uint32_t>(snap.dlpi_adds >> 32U),
      static_cast<uint32_t>(snap.dlpi_subs),
      static_cast<uint32_t>(snap.dlpi_subs >> 32U),
      (snap.valid ? 1U : 0U) | (snap.have_counters ? 2U : 0U),
  };
  for (size_t i = 0U; i != 11U; ++i) {
    __atomic_store_n(&scanned_snapshot_words[i], w[i], __ATOMIC_RELAXED);
  }
  __atomic_store_n(&scanned_snapshot_seq, seq + 2U, __ATOMIC_RELEASE);
}

[[nodiscard]] LoaderSnapshot load_scanned_snapshot() noexcept {
  for (unsigned spin = 0U; spin != 64U; ++spin) {
    const uint32_t before = __atomic_load_n(&scanned_snapshot_seq, __ATOMIC_ACQUIRE);
    if ((before & 1U) != 0U) {
      const uint64_t ws = __atomic_load_n(&writer_state, __ATOMIC_ACQUIRE);
      const pid_t pid = raw_sys::sys_getpid();
      if (ws == 0U || pid <= 0 || static_cast<uint32_t>(ws >> 32U) != static_cast<uint32_t>(pid)) {
        return {};
      }
      raw_sys::sys_sched_yield();
      continue;
    }
    uint32_t w[11]{};
    for (size_t i = 0U; i != 11U; ++i) {
      w[i] = __atomic_load_n(&scanned_snapshot_words[i], __ATOMIC_RELAXED);
    }
    std::atomic_thread_fence(std::memory_order_acquire);
    const uint32_t after = __atomic_load_n(&scanned_snapshot_seq, __ATOMIC_ACQUIRE);
    if (before == after) return unpack_loader_snapshot(w);
  }
  return {};
}

class TryWriter {
 public:
  TryWriter() noexcept {
    const auto pid = raw_sys::sys_getpid();
    if (pid <= 0) return;
    const auto owner = static_cast<uint32_t>(pid);
    uint64_t state = __atomic_load_n(&writer_state, __ATOMIC_ACQUIRE);
    if (state != 0U && static_cast<uint32_t>(state >> 32U) != owner) {
      // No parent writer survives fork in this address space. Published entries
      // and their loader references are inherited unchanged; only unpublished
      // cells may be reclaimed by the new child writer.
      if (!__atomic_compare_exchange_n(&writer_state, &state, 0U, false, __ATOMIC_ACQ_REL,
                                       __ATOMIC_ACQUIRE))
        return;
    }
    state = 0U;
    const uint64_t writing = (static_cast<uint64_t>(owner) << 32U) | 1U;
    if (!__atomic_compare_exchange_n(&writer_state, &state, writing, false, __ATOMIC_ACQUIRE,
                                     __ATOMIC_ACQUIRE))
      return;
    const uint32_t snap_seq = __atomic_load_n(&scanned_snapshot_seq, __ATOMIC_ACQUIRE);
    if ((snap_seq & 1U) != 0U) {
      __atomic_store_n(&scanned_snapshot_words[10], 0U, __ATOMIC_RELAXED);
      __atomic_store_n(&scanned_snapshot_seq, snap_seq + 1U, __ATOMIC_RELEASE);
    }
    for (auto& cell : providers) {
      const uint64_t phase = __atomic_load_n(&cell.state, __ATOMIC_ACQUIRE);
      if (phase != 0U && phase != kLive) __atomic_store_n(&cell.state, 0U, __ATOMIC_RELEASE);
    }
    acquired_ = true;
  }
  TryWriter(const TryWriter&) = delete;
  TryWriter& operator=(const TryWriter&) = delete;
  ~TryWriter() noexcept {
    if (acquired_) {
      __atomic_store_n(&writer_state, 0U, __ATOMIC_RELEASE);
      __atomic_fetch_add(&writer_seq, 1U, __ATOMIC_RELEASE);
      raw_sys::sys_futex_wake_private(&writer_seq, 0x7fffffff);
    }
  }
  [[nodiscard]] bool acquired() const noexcept { return acquired_; }

 private:
  bool acquired_ = false;
};

[[nodiscard]] bool complete(const UnwindProviderApi& api) noexcept {
  return api.get_ip != nullptr && api.set_gr != nullptr && api.set_ip != nullptr &&
         api.resume != nullptr;
}
[[nodiscard]] bool equal(const UnwindProviderApi& a, const UnwindProviderApi& b) noexcept {
  return a.get_ip == b.get_ip && a.set_gr == b.set_gr && a.set_ip == b.set_ip &&
         a.resume == b.resume;
}
struct MainExecutableImage {
  uintptr_t base = 0U;
  TextRange text[kTextCapacity]{};
  size_t text_count = 0U;
  bool valid = false;

  [[nodiscard]] bool contains_exec(uintptr_t addr) const noexcept {
    if (!valid || addr == 0U) return false;
    for (size_t i = 0U; i != text_count; ++i) {
      if (addr >= text[i].begin && addr < text[i].end) return true;
    }
    return false;
  }
};

[[nodiscard]] MainExecutableImage capture_main_executable_image(uintptr_t main_phdr,
                                                                unsigned long main_phnum) noexcept {
  MainExecutableImage out{};
  const unsigned long phent = ::getauxval(AT_PHENT);
  if (main_phdr == 0U || main_phnum == 0U || (phent != 0U && phent != sizeof(ElfW(Phdr)))) {
    return out;
  }
  const auto* phdrs = reinterpret_cast<const ElfW(Phdr)*>(main_phdr);
  ElfW(Addr) dlpi_addr = 0;
  bool have_addr = false;
  for (unsigned long i = 0UL; i != main_phnum; ++i) {
    if (phdrs[i].p_type == PT_PHDR) {
      const auto vaddr = static_cast<uintptr_t>(phdrs[i].p_vaddr);
      if (main_phdr >= vaddr) {
        dlpi_addr = static_cast<ElfW(Addr)>(main_phdr - vaddr);
        have_addr = true;
      }
      break;
    }
  }
  if (!have_addr) {
    struct Probe {
      uintptr_t phdr;
      unsigned long phnum;
      ElfW(Addr) addr;
      bool found;
    } probe{main_phdr, main_phnum, 0, false};
    (void)system_phdr::iterate(
        [](dl_phdr_info* info, size_t, void* data) noexcept -> int {
          auto* p = static_cast<Probe*>(data);
          if (info != nullptr && reinterpret_cast<uintptr_t>(info->dlpi_phdr) == p->phdr &&
              info->dlpi_phnum == p->phnum) {
            p->addr = info->dlpi_addr;
            p->found = true;
            return 1;
          }
          return 0;
        },
        &probe);
    if (!probe.found) return out;
    dlpi_addr = probe.addr;
  }
  const auto addr_base = static_cast<uintptr_t>(dlpi_addr);
  for (unsigned long i = 0UL; i != main_phnum; ++i) {
    const auto& phdr = phdrs[i];
    if (phdr.p_type != PT_LOAD) continue;
    const auto vaddr = static_cast<uintptr_t>(phdr.p_vaddr);
    const auto memsz = static_cast<uintptr_t>(phdr.p_memsz);
    if (vaddr > UINTPTR_MAX - addr_base) return {};
    const uintptr_t seg_begin = addr_base + vaddr;
    if (phdr.p_offset == 0U && out.base == 0U) out.base = seg_begin;
    if ((phdr.p_flags & PF_X) != 0U && memsz != 0U) {
      if (memsz > UINTPTR_MAX - seg_begin || out.text_count == kTextCapacity) return {};
      out.text[out.text_count++] = {seg_begin, seg_begin + memsz};
    }
  }
  out.valid = (out.base != 0U && out.text_count != 0U);
  return out;
}

[[nodiscard]] uintptr_t resolve_module_base(const void* address,
                                            const MainExecutableImage& main_img) noexcept {
  if (address == nullptr) return 0U;
  Dl_info info{};
  if (::dladdr(const_cast<void*>(address), &info) != 0) {
    return reinterpret_cast<uintptr_t>(info.dli_fbase);
  }
  // glibc -static and -static-pie binaries leave dladdr() unpopulated for the
  // main executable itself; fall back to its auxiliary PHDR executable segments.
  if (main_img.valid && main_img.contains_exec(reinterpret_cast<uintptr_t>(address))) {
    return main_img.base;
  }
  return 0U;
}

[[nodiscard]] bool same_module(void* address, uintptr_t base,
                               const MainExecutableImage& main_img) noexcept {
  const uintptr_t resolved = resolve_module_base(address, main_img);
  return resolved != 0U && resolved == base;
}
[[nodiscard]] bool matches_module(const UnwindProviderApi& api, uintptr_t base,
                                  const MainExecutableImage& main_img) noexcept {
  return complete(api) && same_module(reinterpret_cast<void*>(api.get_ip), base, main_img) &&
         same_module(reinterpret_cast<void*>(api.set_gr), base, main_img) &&
         same_module(reinterpret_cast<void*>(api.set_ip), base, main_img) &&
         same_module(reinterpret_cast<void*>(api.resume), base, main_img);
}
[[nodiscard]] uintptr_t module_base(const dl_phdr_info& image) noexcept {
  for (size_t i = 0U; i != image.dlpi_phnum; ++i) {
    const auto& phdr = image.dlpi_phdr[i];
    if (phdr.p_type == PT_LOAD && phdr.p_offset == 0U) {
      const auto vaddr = static_cast<uintptr_t>(phdr.p_vaddr);
      if (vaddr <= UINTPTR_MAX - image.dlpi_addr) return image.dlpi_addr + vaddr;
      return 0U;
    }
  }
  return 0U;
}
[[nodiscard]] const Descriptor* find_published_base(uintptr_t base) noexcept {
  for (const auto& cell : providers) {
    if (__atomic_load_n(&cell.state, __ATOMIC_ACQUIRE) == kLive && cell.module_base == base)
      return &cell;
  }
  return nullptr;
}

// The writer owns unpublished fields. Readers first acquire kLive and never
// touch a failed/partially initialized descriptor. Published fields never change.
[[nodiscard]] UnwindProviderError publish_snapshot(uintptr_t base, const TextRange* text,
                                                   size_t text_count, const UnwindProviderApi& api,
                                                   void* retained) noexcept {
  for (const auto& cell : providers) {
    if (__atomic_load_n(&cell.state, __ATOMIC_ACQUIRE) == kLive && cell.module_base == base)
      return equal(cell.api, api) ? UnwindProviderError::kNone
                                  : UnwindProviderError::kConflictingProvider;
  }
  if (text == nullptr || text_count == 0U) return UnwindProviderError::kInvalidImage;
  if (text_count > kTextCapacity) return UnwindProviderError::kCapacity;
  Descriptor* selected = nullptr;
  for (auto& cell : providers) {
    if (__atomic_load_n(&cell.state, __ATOMIC_ACQUIRE) == 0U) {
      selected = &cell;
      break;
    }
  }
  if (selected == nullptr) return UnwindProviderError::kCapacity;
  __atomic_store_n(&selected->state, 1U, __ATOMIC_RELEASE);
  selected->text_count = text_count;
  selected->api.get_ip = api.get_ip;
  selected->api.set_gr = api.set_gr;
  selected->api.set_ip = api.set_ip;
  selected->api.resume = api.resume;
  selected->module_base = base;
  selected->retained_handle = retained;
  for (size_t i = 0U; i != text_count; ++i) selected->text[i] = text[i];
  const uintptr_t entries[]{
      reinterpret_cast<uintptr_t>(api.get_ip), reinterpret_cast<uintptr_t>(api.set_gr),
      reinterpret_cast<uintptr_t>(api.set_ip), reinterpret_cast<uintptr_t>(api.resume)};
  for (const uintptr_t entry : entries) {
    bool executable = false;
    for (size_t i = 0U; i != selected->text_count; ++i) {
      if (entry >= selected->text[i].begin && entry < selected->text[i].end) {
        executable = true;
        break;
      }
    }
    if (!executable) {
      __atomic_store_n(&selected->state, 0U, __ATOMIC_RELEASE);
      return UnwindProviderError::kInvalidApi;
    }
  }
  __atomic_store_n(&selected->state, kLive, __ATOMIC_RELEASE);
  return UnwindProviderError::kNone;
}

constexpr size_t kDiscoveryMinBatchCapacity = 64U;
constexpr size_t kDiscoverySeenCapacity = 4096U;
constexpr size_t kDiscoverySeenTableSize = 8192U;
static_assert((kDiscoverySeenTableSize & (kDiscoverySeenTableSize - 1U)) == 0U &&
                  kDiscoverySeenCapacity < kDiscoverySeenTableSize,
              "Seen hash table must stay under half occupancy");

struct CandidateSnapshot {
  uintptr_t base = 0U;
  uintptr_t probe_addr = 0U;
  TextRange text[kTextCapacity]{};
  size_t text_count = 0U;
  bool text_overflow = false;
  bool range_overflow = false;
  bool own_image = false;
  bool main_image = false;
  bool is_main_phdr = false;
  bool has_name = false;
  bool has_soname = false;
  char name[1024]{};
  char soname[256]{};
};

struct Discovery {
  UnwindProviderApi known{};
  uintptr_t known_base = 0U;
  uintptr_t sdk_base = 0U;
  uintptr_t main_phdr = 0U;
  unsigned long main_phnum = 0U;
  MainExecutableImage main_image{};
  bool explicit_only = false;
  bool explicit_captured = false;
  bool found = false;
  bool batch_full = false;
  bool capacity_reached = false;
  UnwindProviderError error = UnwindProviderError::kNone;
  CandidateSnapshot* batch = nullptr;
  size_t batch_capacity = 0U;
  size_t batch_count = 0U;
  uintptr_t seen_table[kDiscoverySeenTableSize]{};
  size_t seen_count = 0U;
  size_t callback_index = 0U;
  size_t resume_index = 0U;
  LoaderSnapshot pass_counters{};
  ElfW(Addr) known_dlpi_addr = 0;
  ElfW(Phdr) known_phdrs[kDiscoveryPhdrCapacity] {};
  ElfW(Half) known_phnum = 0;
  bool have_known_phdrs = false;
};

struct DiscoveryBuffer {
  Discovery* ptr = nullptr;
  size_t bytes = 0U;
  explicit DiscoveryBuffer(size_t desired_batch_cap) noexcept {
    const size_t raw_page = raw_sys::page_size();
    const size_t page = raw_page != 0U ? raw_page : 4096U;
    size_t batch_cap = desired_batch_cap == 0U ? 1U : desired_batch_cap;
    if (batch_cap > kDiscoverySeenCapacity) batch_cap = kDiscoverySeenCapacity;
    constexpr size_t batch_offset =
        ((sizeof(Discovery) + alignof(CandidateSnapshot) - 1U) / alignof(CandidateSnapshot)) *
        alignof(CandidateSnapshot);
    auto try_map = [&](size_t cap, size_t* mapped_bytes) noexcept -> void* {
      const size_t raw_bytes = batch_offset + cap * sizeof(CandidateSnapshot);
      const size_t map_bytes = ((raw_bytes + page - 1U) / page) * page;
      void* map =
          ::mmap(nullptr, map_bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
      if (map == MAP_FAILED || map == nullptr) return nullptr;
      *mapped_bytes = map_bytes;
      return map;
    };
    size_t map_bytes = 0U;
    void* map = try_map(batch_cap, &map_bytes);
    if (map == nullptr && batch_cap > kDiscoveryMinBatchCapacity) {
      batch_cap = kDiscoveryMinBatchCapacity;
      map = try_map(batch_cap, &map_bytes);
    }
    if (map != nullptr) {
      ptr = static_cast<Discovery*>(map);
      bytes = map_bytes;
      ptr->error = UnwindProviderError::kNone;
      ptr->batch = reinterpret_cast<CandidateSnapshot*>(static_cast<uint8_t*>(map) + batch_offset);
      ptr->batch_capacity = batch_cap;
    }
  }
  ~DiscoveryBuffer() noexcept {
    if (ptr != nullptr) ::munmap(ptr, bytes);
  }
  DiscoveryBuffer(const DiscoveryBuffer&) = delete;
  DiscoveryBuffer& operator=(const DiscoveryBuffer&) = delete;
};

[[nodiscard]] bool ptr_in_ranges(const TextRange* ranges, size_t count, uintptr_t addr,
                                 size_t size) noexcept {
  if (addr == 0U || size == 0U || addr > UINTPTR_MAX - size) return false;
  const uintptr_t end = addr + size;
  for (size_t i = 0U; i != count; ++i) {
    if (addr >= ranges[i].begin && end <= ranges[i].end) return true;
  }
  return false;
}

[[nodiscard]] bool extract_soname(const dl_phdr_info& image, char* out, size_t out_cap) noexcept {
  if (image.dlpi_phdr == nullptr || image.dlpi_phnum == 0U || out == nullptr || out_cap == 0U)
    return false;
  TextRange readable[16]{};
  size_t rcount = 0U;
  const ElfW(Phdr)* dyn_phdr = nullptr;
  for (size_t i = 0U; i != image.dlpi_phnum; ++i) {
    const auto& phdr = image.dlpi_phdr[i];
    if (phdr.p_type == PT_LOAD && (phdr.p_flags & PF_R) != 0U && phdr.p_memsz != 0U) {
      const auto vaddr = static_cast<uintptr_t>(phdr.p_vaddr);
      const auto size = static_cast<uintptr_t>(phdr.p_memsz);
      if (vaddr <= UINTPTR_MAX - image.dlpi_addr && size <= UINTPTR_MAX - image.dlpi_addr - vaddr &&
          rcount < 16U) {
        readable[rcount].begin = image.dlpi_addr + vaddr;
        readable[rcount].end = readable[rcount].begin + size;
        ++rcount;
      }
    } else if (phdr.p_type == PT_DYNAMIC && dyn_phdr == nullptr) {
      dyn_phdr = &phdr;
    }
  }
  if (dyn_phdr == nullptr || rcount == 0U || dyn_phdr->p_memsz < sizeof(ElfW(Dyn))) return false;
  const auto dyn_vaddr = static_cast<uintptr_t>(dyn_phdr->p_vaddr);
  const auto dyn_size = static_cast<uintptr_t>(dyn_phdr->p_memsz);
  if (dyn_vaddr > UINTPTR_MAX - image.dlpi_addr) return false;
  const uintptr_t dyn_addr = image.dlpi_addr + dyn_vaddr;
  if (!ptr_in_ranges(readable, rcount, dyn_addr, dyn_size)) return false;
  const auto* dyn = reinterpret_cast<const ElfW(Dyn)*>(dyn_addr);
  const size_t dyn_count = dyn_size / sizeof(ElfW(Dyn));
  uintptr_t raw_strtab = 0U;
  size_t strsz = 0U;
  size_t soname_off = 0U;
  bool have_strtab = false, have_strsz = false, have_soname = false;
  for (size_t i = 0U; i != dyn_count; ++i) {
    if (dyn[i].d_tag == DT_NULL) break;
    if (dyn[i].d_tag == DT_STRTAB) {
      have_strtab = true;
      raw_strtab = static_cast<uintptr_t>(dyn[i].d_un.d_ptr);
    } else if (dyn[i].d_tag == DT_STRSZ) {
      have_strsz = true;
      strsz = static_cast<size_t>(dyn[i].d_un.d_val);
    } else if (dyn[i].d_tag == DT_SONAME) {
      have_soname = true;
      soname_off = static_cast<size_t>(dyn[i].d_un.d_val);
    }
  }
  if (!have_strtab || !have_strsz || !have_soname || strsz == 0U || soname_off >= strsz)
    return false;
  uintptr_t strtab = 0U;
  if (raw_strtab >= image.dlpi_addr && ptr_in_ranges(readable, rcount, raw_strtab, strsz)) {
    strtab = raw_strtab;
  } else if (raw_strtab <= UINTPTR_MAX - image.dlpi_addr &&
             ptr_in_ranges(readable, rcount, image.dlpi_addr + raw_strtab, strsz)) {
    strtab = image.dlpi_addr + raw_strtab;
  } else {
    return false;
  }
  const auto* s = reinterpret_cast<const char*>(strtab + soname_off);
  const size_t avail = strsz - soname_off;
  size_t len = 0U;
  while (len < avail && len < out_cap && s[len] != '\0') ++len;
  if (len == 0U || len == avail || len == out_cap) return false;
  std::memcpy(out, s, len + 1U);
  return true;
}

[[nodiscard]] size_t seen_slot(uintptr_t base) noexcept {
  return static_cast<size_t>(splitmix64(static_cast<uint64_t>(base))) &
         (kDiscoverySeenTableSize - 1U);
}

[[nodiscard]] bool base_seen(const Discovery& scan, uintptr_t base) noexcept {
  if (scan.seen_count == 0U || base == 0U) return false;
  size_t slot = seen_slot(base);
  for (size_t probe = 0U; probe != kDiscoverySeenTableSize; ++probe) {
    const uintptr_t entry = scan.seen_table[slot];
    if (entry == base) return true;
    if (entry == 0U) return false;
    slot = (slot + 1U) & (kDiscoverySeenTableSize - 1U);
  }
  return false;
}

void record_seen_base(Discovery& scan, uintptr_t base) noexcept {
  if (base == 0U || scan.seen_count >= kDiscoverySeenCapacity) return;
  size_t slot = seen_slot(base);
  for (size_t probe = 0U; probe != kDiscoverySeenTableSize; ++probe) {
    const uintptr_t entry = scan.seen_table[slot];
    if (entry == base) return;
    if (entry == 0U) {
      scan.seen_table[slot] = base;
      ++scan.seen_count;
      return;
    }
    slot = (slot + 1U) & (kDiscoverySeenTableSize - 1U);
  }
}

void close_retained_pin(void* retained) noexcept {
  if (retained == nullptr) return;
#if YUKIIHOOK_ENABLE_SYMBOL_HOOK
  (void)detail::symbol_native_source_pin_close(retained);
#else
  (void)::dlclose(retained);
#endif
}

int collect_candidates(dl_phdr_info* image, size_t size, void* opaque) noexcept {
  if (image == nullptr || opaque == nullptr) return 0;
  auto& scan = *static_cast<Discovery*>(opaque);
  extract_dlpi_counters(image, size, &scan.pass_counters);
  const size_t cur_index = scan.callback_index++;
  const uintptr_t base = module_base(*image);
  if (base == 0U || (scan.explicit_only && base != scan.known_base)) return 0;
  for (const auto& cell : providers) {
    if (__atomic_load_n(&cell.state, __ATOMIC_ACQUIRE) == kLive && cell.module_base == base) {
      if (base == scan.known_base && !equal(cell.api, scan.known)) {
        scan.error = UnwindProviderError::kConflictingProvider;
        return 1;
      }
      if (base == scan.known_base) {
        scan.found = true;
        if (scan.explicit_only) {
          scan.explicit_captured = true;
          return 1;
        }
      }
      return 0;
    }
  }
  if (base_seen(scan, base)) return 0;
  const bool seen_full = scan.seen_count == kDiscoverySeenCapacity;
  if (seen_full && cur_index < scan.resume_index && base != scan.known_base) return 0;
  if (scan.batch_count == scan.batch_capacity) {
    scan.batch_full = true;
    return 1;
  }
  if (!seen_full) record_seen_base(scan, base);
  if (cur_index >= scan.resume_index) scan.resume_index = cur_index + 1U;

  auto& cand = scan.batch[scan.batch_count++];
  cand = CandidateSnapshot{};
  cand.base = base;
  const bool phdr_is_main = scan.main_phdr != 0U && scan.main_phnum != 0U &&
                            reinterpret_cast<uintptr_t>(image->dlpi_phdr) == scan.main_phdr &&
                            image->dlpi_phnum == scan.main_phnum;
  cand.own_image = scan.sdk_base != 0U && scan.sdk_base == base;
  cand.main_image = !cand.own_image && phdr_is_main;
  cand.is_main_phdr = phdr_is_main;
  for (size_t i = 0U; i != image->dlpi_phnum; ++i) {
    const auto& phdr = image->dlpi_phdr[i];
    if (phdr.p_type != PT_LOAD || (phdr.p_flags & PF_X) == 0U || phdr.p_memsz == 0U) continue;
    const auto vaddr = static_cast<uintptr_t>(phdr.p_vaddr);
    const auto size = static_cast<uintptr_t>(phdr.p_memsz);
    if (vaddr > UINTPTR_MAX - image->dlpi_addr || size > UINTPTR_MAX - image->dlpi_addr - vaddr) {
      cand.range_overflow = true;
      break;
    }
    if (cand.text_count == kTextCapacity) {
      cand.text_overflow = true;
      break;
    }
    auto& range = cand.text[cand.text_count++];
    range.begin = image->dlpi_addr + vaddr;
    range.end = range.begin + size;
    if (cand.probe_addr == 0U) cand.probe_addr = range.begin;
  }
  if (cand.probe_addr == 0U) cand.probe_addr = base;
  if (base == scan.known_base) {
    cand.probe_addr = reinterpret_cast<uintptr_t>(scan.known.get_ip);
    scan.known_dlpi_addr = image->dlpi_addr;
    if (image->dlpi_phdr != nullptr && image->dlpi_phnum > 0U &&
        image->dlpi_phnum <= kDiscoveryPhdrCapacity) {
      std::memcpy(scan.known_phdrs, image->dlpi_phdr, image->dlpi_phnum * sizeof(ElfW(Phdr)));
      scan.known_phnum = image->dlpi_phnum;
      scan.have_known_phdrs = true;
    }
  }
  if (image->dlpi_name != nullptr && image->dlpi_name[0] != '\0') {
    size_t len = 0U;
    while (len < sizeof(cand.name) && image->dlpi_name[len] != '\0') ++len;
    if (len < sizeof(cand.name)) {
      std::memcpy(cand.name, image->dlpi_name, len + 1U);
      cand.has_name = true;
    }
  }
  cand.has_soname = extract_soname(*image, cand.soname, sizeof(cand.soname));
  if (scan.explicit_only) {
    scan.explicit_captured = true;
    return 1;
  }
  return 0;
}

[[nodiscard]] UnwindProviderError process_candidate(Discovery& scan,
                                                    const CandidateSnapshot& cand) noexcept {
  const bool is_known = cand.base == scan.known_base;
  if (cand.range_overflow || cand.text_count == 0U) {
    return is_known ? UnwindProviderError::kInvalidImage : UnwindProviderError::kNone;
  }
  if (cand.text_overflow) {
    return is_known ? UnwindProviderError::kCapacity : UnwindProviderError::kNone;
  }
  if (const Descriptor* existing = find_published_base(cand.base); existing != nullptr) {
    if (!is_known) return UnwindProviderError::kNone;
    if (equal(existing->api, scan.known)) {
      scan.found = true;
      return UnwindProviderError::kNone;
    }
    return UnwindProviderError::kConflictingProvider;
  }
  void* retained = nullptr;
  if (cand.main_image) {
    retained = ::dlopen(nullptr, RTLD_NOW | RTLD_LOCAL);
  } else if (!cand.own_image && (cand.has_name || cand.has_soname)) {
    // During PRE_INIT, Bionic's NOLOAD lookup can reenter constructors of the active
    // image unless pinned for this internal loader call.
    void* pin_token = detail::symbol_native_pin_begin(cand.probe_addr);
    if (cand.has_name) retained = ::dlopen(cand.name, RTLD_NOLOAD | RTLD_NOW | RTLD_LOCAL);
    if (retained == nullptr && cand.has_soname)
      retained = ::dlopen(cand.soname, RTLD_NOLOAD | RTLD_NOW | RTLD_LOCAL);
    detail::symbol_native_pin_end(pin_token);
  }
  const bool allow_unpinned_main = is_known && cand.is_main_phdr;
  if (!cand.own_image && !allow_unpinned_main && retained == nullptr) {
    return is_known ? UnwindProviderError::kModuleUnavailable : UnwindProviderError::kNone;
  }
  UnwindProviderApi api{};
  if (is_known) {
    if (!cand.own_image && !cand.main_image) {
      if (!scan.have_known_phdrs) {
        close_retained_pin(retained);
        return UnwindProviderError::kCapacity;
      }
      dl_phdr_info known_image{};
      known_image.dlpi_addr = scan.known_dlpi_addr;
      known_image.dlpi_phdr = scan.known_phdrs;
      known_image.dlpi_phnum = scan.known_phnum;
      known_image.dlpi_name = cand.has_name ? cand.name : (cand.has_soname ? cand.soname : nullptr);
      const auto proof = x64_source::verify_dso_handle(
          retained, known_image, reinterpret_cast<uintptr_t>(scan.known.get_ip));
      if (proof != x64_source::Error::kNone) {
        close_retained_pin(retained);
        return proof == x64_source::Error::kOutOfMemory ? UnwindProviderError::kOutOfMemory
                                                        : UnwindProviderError::kModuleUnavailable;
      }
    }
    api = scan.known;
  } else if (cand.own_image) {
    void* lookup_handle = nullptr;
    if (cand.is_main_phdr) {
      lookup_handle = ::dlopen(nullptr, RTLD_NOW | RTLD_LOCAL);
    } else if (cand.has_name || cand.has_soname) {
      void* pin_token = detail::symbol_native_pin_begin(cand.probe_addr);
      if (cand.has_name) lookup_handle = ::dlopen(cand.name, RTLD_NOLOAD | RTLD_NOW | RTLD_LOCAL);
      if (lookup_handle == nullptr && cand.has_soname)
        lookup_handle = ::dlopen(cand.soname, RTLD_NOLOAD | RTLD_NOW | RTLD_LOCAL);
      detail::symbol_native_pin_end(pin_token);
    }
    if (lookup_handle == nullptr) return UnwindProviderError::kNone;
    api.get_ip = reinterpret_cast<decltype(api.get_ip)>(::dlsym(lookup_handle, "_Unwind_GetIP"));
    if (api.get_ip != nullptr &&
        same_module(reinterpret_cast<void*>(api.get_ip), cand.base, scan.main_image)) {
      api.set_gr = reinterpret_cast<decltype(api.set_gr)>(::dlsym(lookup_handle, "_Unwind_SetGR"));
      api.set_ip = reinterpret_cast<decltype(api.set_ip)>(::dlsym(lookup_handle, "_Unwind_SetIP"));
      api.resume = reinterpret_cast<decltype(api.resume)>(::dlsym(lookup_handle, "_Unwind_Resume"));
    }
    close_retained_pin(lookup_handle);
  } else {
    api.get_ip = reinterpret_cast<decltype(api.get_ip)>(::dlsym(retained, "_Unwind_GetIP"));
    if (api.get_ip != nullptr &&
        same_module(reinterpret_cast<void*>(api.get_ip), cand.base, scan.main_image)) {
      api.set_gr = reinterpret_cast<decltype(api.set_gr)>(::dlsym(retained, "_Unwind_SetGR"));
      api.set_ip = reinterpret_cast<decltype(api.set_ip)>(::dlsym(retained, "_Unwind_SetIP"));
      api.resume = reinterpret_cast<decltype(api.resume)>(::dlsym(retained, "_Unwind_Resume"));
    }
  }
  if (!matches_module(api, cand.base, scan.main_image)) {
    close_retained_pin(retained);
    return is_known ? UnwindProviderError::kInvalidApi : UnwindProviderError::kNone;
  }
  const UnwindProviderError pub_err =
      publish_snapshot(cand.base, cand.text, cand.text_count, api, retained);
  if (pub_err != UnwindProviderError::kNone) {
    close_retained_pin(retained);
    if (pub_err == UnwindProviderError::kCapacity && !is_known) scan.capacity_reached = true;
    return is_known ? pub_err : UnwindProviderError::kNone;
  }
  if (is_known) scan.found = true;
  return UnwindProviderError::kNone;
}

[[nodiscard]] UnwindProviderError run_discovery_pass(Discovery& scan, bool explicit_only) noexcept {
  scan.explicit_only = explicit_only;
  scan.explicit_captured = false;
  if (scan.seen_count != 0U) {
    std::memset(scan.seen_table, 0, sizeof(scan.seen_table));
    scan.seen_count = 0U;
  }
  scan.resume_index = 0U;
  scan.capacity_reached = false;
  bool have_prev_counters = false;
  uint64_t prev_dlpi_subs = 0U;
  size_t prev_callback_total = 0U;
  unsigned unload_rescan_budget = 4U;
  for (;;) {
    scan.batch_count = 0U;
    scan.batch_full = false;
    scan.explicit_captured = false;
    scan.error = UnwindProviderError::kNone;
    scan.callback_index = 0U;
    scan.pass_counters = {};
    const int result = system_phdr::iterate(collect_candidates, &scan);
    if (scan.error != UnwindProviderError::kNone) return scan.error;
    if (result != 0 && !scan.batch_full && !scan.explicit_captured)
      return UnwindProviderError::kLoaderFailure;
    for (size_t i = 0U; i != scan.batch_count; ++i) {
      const UnwindProviderError err = process_candidate(scan, scan.batch[i]);
      if (err != UnwindProviderError::kNone) return err;
      if (scan.capacity_reached && !explicit_only) return UnwindProviderError::kNone;
    }
    if (scan.explicit_captured) break;
    bool unloaded_between_batches = false;
    if (scan.pass_counters.have_counters) {
      if (have_prev_counters && scan.pass_counters.dlpi_subs != prev_dlpi_subs) {
        unloaded_between_batches = true;
      }
      prev_dlpi_subs = scan.pass_counters.dlpi_subs;
      have_prev_counters = true;
    } else if (!scan.batch_full) {
      if (prev_callback_total != 0U && scan.callback_index < prev_callback_total) {
        unloaded_between_batches = true;
      }
      prev_callback_total = scan.callback_index;
    }
    if (!scan.batch_full) {
      if (unloaded_between_batches && scan.seen_count == kDiscoverySeenCapacity &&
          unload_rescan_budget != 0U) {
        --unload_rescan_budget;
        scan.resume_index = 0U;
        continue;
      }
      break;
    }
    if (unloaded_between_batches && scan.seen_count == kDiscoverySeenCapacity &&
        unload_rescan_budget != 0U) {
      --unload_rescan_budget;
      scan.resume_index = 0U;
    }
  }
  return scan.found ? UnwindProviderError::kNone : UnwindProviderError::kModuleUnavailable;
}

[[nodiscard]] UnwindProviderError discover_with_known(
    const UnwindProviderApi& known, bool explicit_only,
    LoaderSnapshot* out_snapshot = nullptr) noexcept {
  if (!complete(known)) return UnwindProviderError::kInvalidApi;
  TryWriter writer;
  if (!writer.acquired()) return UnwindProviderError::kBusy;
  LoaderSnapshot before_scan{};
  if (!explicit_only && out_snapshot != nullptr) capture_loader_snapshot(&before_scan);
  const auto main_phdr = static_cast<uintptr_t>(::getauxval(AT_PHDR));
  const unsigned long main_phnum = ::getauxval(AT_PHNUM);
  const MainExecutableImage main_image = capture_main_executable_image(main_phdr, main_phnum);
  const uintptr_t base =
      resolve_module_base(reinterpret_cast<const void*>(known.get_ip), main_image);
  if (base == 0U) return UnwindProviderError::kModuleUnavailable;
  if (!matches_module(known, base, main_image)) return UnwindProviderError::kInvalidApi;
  const uintptr_t sdk_base =
      resolve_module_base(reinterpret_cast<const void*>(&prepare_unwind_providers), main_image);
  size_t desired_batch_cap = 1U;
  if (!explicit_only) {
    const uint64_t image_count = before_scan.image_count;
    if (image_count >= static_cast<uint64_t>(kDiscoverySeenCapacity) - 16U) {
      desired_batch_cap = kDiscoverySeenCapacity;
    } else {
      const size_t estimated = static_cast<size_t>(image_count) + 16U;
      desired_batch_cap =
          estimated < kDiscoveryMinBatchCapacity ? kDiscoveryMinBatchCapacity : estimated;
    }
  }
  DiscoveryBuffer scan_buf(desired_batch_cap);
  if (scan_buf.ptr == nullptr) return UnwindProviderError::kOutOfMemory;
  Discovery& scan = *scan_buf.ptr;
  scan.known = known;
  scan.known_base = base;
  scan.sdk_base = sdk_base;
  scan.main_phdr = main_phdr;
  scan.main_phnum = main_phnum;
  scan.main_image = main_image;
  const UnwindProviderError primary_err = run_discovery_pass(scan, true);
  if (primary_err != UnwindProviderError::kNone || explicit_only) return primary_err;
  const UnwindProviderError full_err = run_discovery_pass(scan, false);
  if (full_err == UnwindProviderError::kNone && out_snapshot != nullptr) {
    *out_snapshot = before_scan;
    publish_scanned_snapshot(before_scan);
  }
  return full_err;
}
}  // namespace

int32_t unwind_preflight_error(UnwindProviderError error) noexcept {
  switch (error) {
    case UnwindProviderError::kNone:
      return YUKIIHOOK_C_SUCCESS;
    case UnwindProviderError::kBusy:
      return YUKIIHOOK_C_CONCURRENT_UNSAFE;
    case UnwindProviderError::kCapacity:
      return YUKIIHOOK_C_INSUFFICIENT_CAPACITY;
    case UnwindProviderError::kOutOfMemory:
      return YUKIIHOOK_C_OUT_OF_MEMORY;
    default:
      return YUKIIHOOK_C_UNSUPPORTED_PLATFORM;
  }
}

bool prepare_unwind_providers(UnwindProviderError* error) noexcept {
  const UnwindProviderApi known{&_Unwind_GetIP, &_Unwind_SetGR, &_Unwind_SetIP, &_Unwind_Resume};
  LoaderSnapshot snap{};
  const auto result = discover_with_known(known, false, &snap);
  if (result == UnwindProviderError::kNone)
    __atomic_store_n(&primary_ready, true, __ATOMIC_RELEASE);
  if (error != nullptr) *error = result;
  return result == UnwindProviderError::kNone;
}

bool unwind_providers_ready() noexcept { return __atomic_load_n(&primary_ready, __ATOMIC_ACQUIRE); }

namespace {
[[nodiscard]] bool unwind_providers_up_to_date() noexcept {
  if (!unwind_providers_ready()) return false;
  if (symbol_monitor_active_on_current_thread() &&
      !symbol_native_operation_allowed_on_current_thread()) {
    return true;
  }
  LoaderSnapshot current{};
  capture_loader_snapshot(&current);
  const LoaderSnapshot recorded = load_scanned_snapshot();
  return current.valid && snapshots_equal(current, recorded);
}
}  // namespace

bool prepare_unwind_providers_if_needed(UnwindProviderError* error) noexcept {
  if (unwind_providers_up_to_date()) {
    if (error != nullptr) *error = UnwindProviderError::kNone;
    return true;
  }
  constexpr uint64_t kWaitBudgetNs = 5000000000ULL;
  constexpr uint64_t kSliceNs = 50000000ULL;
  const uint64_t start = raw_sys::sys_clock_monotonic_ns();
  const uint64_t deadline =
      start <= UINT64_MAX - kWaitBudgetNs ? start + kWaitBudgetNs : UINT64_MAX;
  for (;;) {
    const uint32_t seq = __atomic_load_n(&writer_seq, __ATOMIC_ACQUIRE);
    if (unwind_providers_up_to_date()) {
      if (error != nullptr) *error = UnwindProviderError::kNone;
      return true;
    }
    UnwindProviderError local_err = UnwindProviderError::kNone;
    if (prepare_unwind_providers(&local_err)) {
      if (error != nullptr) *error = UnwindProviderError::kNone;
      return true;
    }
    if (local_err != UnwindProviderError::kBusy) {
      if (error != nullptr) *error = local_err;
      return false;
    }
    if (unwind_providers_up_to_date()) {
      if (error != nullptr) *error = UnwindProviderError::kNone;
      return true;
    }
    const uint64_t now = raw_sys::sys_clock_monotonic_ns();
    if (now >= deadline) break;
    const uint64_t remaining = deadline - now;
    const uint64_t wait_ns = remaining < kSliceNs ? remaining : kSliceNs;
    if (__atomic_load_n(&writer_state, __ATOMIC_ACQUIRE) != 0U) {
      (void)raw_sys::sys_futex_wait_private_timeout(&writer_seq, seq, wait_ns);
    } else {
      raw_sys::sys_sched_yield();
    }
  }
  if (unwind_providers_up_to_date()) {
    if (error != nullptr) *error = UnwindProviderError::kNone;
    return true;
  }
  if (error != nullptr) *error = UnwindProviderError::kBusy;
  return false;
}

bool register_unwind_provider(const UnwindProviderApi& api, UnwindProviderError* error) noexcept {
  const auto result = discover_with_known(api, true);
  if (error != nullptr) *error = result;
  return result == UnwindProviderError::kNone;
}

const UnwindProviderApi* find_unwind_provider(uintptr_t origin_pc) noexcept {
  if (origin_pc == 0U) return nullptr;
  for (const auto& cell : providers) {
    if (__atomic_load_n(&cell.state, __ATOMIC_ACQUIRE) != kLive) continue;
    for (size_t i = 0U; i != cell.text_count; ++i) {
      if (origin_pc >= cell.text[i].begin && origin_pc < cell.text[i].end) return &cell.api;
    }
  }
  return nullptr;
}
}  // namespace yukiihook::detail

#pragma GCC visibility pop
#endif
