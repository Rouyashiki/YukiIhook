// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/sync.hpp"

#include <sys/mman.h>

#if defined(__arm__) && defined(__ANDROID__)
#include <elf.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#endif

#include "internal/raw_sys.hpp"
#include "internal/sig_guard.hpp"

namespace yukiihook {

namespace sync_detail {
namespace {

#if defined(__arm__) && defined(__ANDROID__)
struct Mapping {
  uintptr_t begin = 0;
  uintptr_t end = 0;
  int protection = 0;
};

[[nodiscard]] bool outside(const Mapping& mapping, uintptr_t pc) {
  pc &= ~uintptr_t{1};
  return pc < mapping.begin || pc >= mapping.end;
}

[[nodiscard]] bool transition_range(const Mapping& mapping, uintptr_t address, size_t size,
                                    uintptr_t page, uintptr_t executing, uintptr_t resume,
                                    uintptr_t syscall_pc, uintptr_t* page_begin) {
  if (page_begin == nullptr || page == 0 || size == 0 || address > UINTPTR_MAX - size ||
      mapping.begin >= mapping.end)
    return false;
  const uintptr_t begin = address - (address % page);
  if ((mapping.protection & PROT_EXEC) == 0 || begin < mapping.begin ||
      begin > UINTPTR_MAX - page || begin + page > mapping.end || address + size > begin + page ||
      !outside(mapping, executing) || !outside(mapping, resume) || !outside(mapping, syscall_pc))
    return false;
  *page_begin = begin;
  return true;
}

using lifecycle_detail::raw_call;

[[nodiscard]] bool raw_one_thread() {
  constexpr char task_path[] = "/proc/self/task";
  long fd = -EINTR;
  while (fd == -EINTR) {
    fd = raw_call(322, static_cast<uintptr_t>(-100), reinterpret_cast<uintptr_t>(task_path),
                  O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  }
  if (fd < 0) return false;
  unsigned count = 0;
  bool complete = false;
  for (;;) {
    alignas(uint64_t) uint8_t entries[1024]{};
    long length = -EINTR;
    while (length == -EINTR) {
      length = raw_call(217, fd, reinterpret_cast<uintptr_t>(entries), sizeof(entries));
    }
    if (length == 0) {
      complete = true;
      break;
    }
    if (length < 0 || static_cast<size_t>(length) > sizeof(entries)) break;
    size_t offset = 0;
    bool valid = true;
    while (offset < static_cast<size_t>(length)) {
      if (static_cast<size_t>(length) - offset < 20) {
        valid = false;
        break;
      }
      const size_t record = entries[offset + 16] | (size_t{entries[offset + 17]} << 8);
      if (record < 20 || record > static_cast<size_t>(length) - offset) {
        valid = false;
        break;
      }
      const uint8_t initial = entries[offset + 19];
      if (initial >= '0' && initial <= '9') ++count;
      offset += record;
    }
    if (!valid || count > 1) break;
  }
  const long closed = raw_call(6, fd, 0, 0);
  return complete && closed == 0 && count == 1;
}

[[nodiscard]] bool raw_one_thread_settled() {
  if (raw_one_thread()) return true;
  // A thread that just returned from pthread_join() can briefly linger in /proc/self/task while
  // the kernel finishes do_exit() -> release_task().
  uint32_t dummy = 0U;
  for (unsigned attempt = 0U; attempt < 12U; ++attempt) {
    raw_sys::sys_futex_wait_private_timeout(&dummy, 0U, 250000ULL);
    if (raw_one_thread()) return true;
  }
  return false;
}

[[nodiscard]] bool parse_hex_u64(const char* p, uint64_t* out, const char** next) noexcept {
  uint64_t val = 0;
  bool any = false;
  while (*p != '\0') {
    const unsigned char c = static_cast<unsigned char>(*p);
    uint64_t d = 0;
    if (c >= '0' && c <= '9')
      d = c - '0';
    else if (c >= 'a' && c <= 'f')
      d = 10U + (c - 'a');
    else if (c >= 'A' && c <= 'F')
      d = 10U + (c - 'A');
    else
      break;
    if (val > (UINT64_MAX - d) >> 4U) return false;
    val = (val << 4U) | d;
    any = true;
    ++p;
  }
  if (!any) return false;
  *out = val;
  *next = p;
  return true;
}

[[nodiscard]] bool parse_dec_u64(const char* p, uint64_t* out, const char** next) noexcept {
  uint64_t val = 0;
  bool any = false;
  while (*p >= '0' && *p <= '9') {
    const uint64_t d = static_cast<uint64_t>(*p - '0');
    if (val > (UINT64_MAX - d) / 10ULL) return false;
    val = (val * 10ULL) + d;
    any = true;
    ++p;
  }
  if (!any) return false;
  *out = val;
  *next = p;
  return true;
}

[[nodiscard]] bool supported_translator(int fd, const Elf64_Ehdr& header, uint64_t file_size) {
  constexpr uint8_t supported_id[20] = {0x34, 0x44, 0x9e, 0xa9, 0xd1, 0xce, 0x2d, 0xf9, 0xfe, 0x0b,
                                        0xd9, 0x95, 0x42, 0x73, 0x05, 0x73, 0xbe, 0x95, 0xc6, 0xf8};
  if (file_size > INT64_MAX || header.e_phentsize != sizeof(Elf64_Phdr) || header.e_phnum > 128 ||
      header.e_phoff > file_size ||
      uint64_t{header.e_phnum} * sizeof(Elf64_Phdr) > file_size - header.e_phoff)
    return false;
  for (unsigned index = 0; index < header.e_phnum; ++index) {
    Elf64_Phdr segment{};
    if (raw_sys::sys_pread64(fd, &segment, sizeof(segment),
                             header.e_phoff + (uint64_t{index} * sizeof(segment))) !=
        static_cast<ssize_t>(sizeof(segment)))
      return false;
    if (segment.p_type != PT_NOTE) continue;
    if (segment.p_filesz > 4096 || segment.p_offset > file_size ||
        segment.p_filesz > file_size - segment.p_offset)
      return false;
    uint8_t notes[4096];
    if (raw_sys::sys_pread64(fd, notes, static_cast<size_t>(segment.p_filesz), segment.p_offset) !=
        static_cast<ssize_t>(segment.p_filesz))
      return false;
    size_t offset = 0;
    while (segment.p_filesz - offset >= sizeof(Elf64_Nhdr)) {
      Elf64_Nhdr note{};
      memcpy(&note, notes + offset, sizeof(note));
      offset += sizeof(note);
      if (note.n_namesz > 4096 || note.n_descsz > 4096) return false;
      const size_t name_size = (note.n_namesz + 3U) & ~size_t{3};
      const size_t data_size = (note.n_descsz + 3U) & ~size_t{3};
      if (name_size + data_size > segment.p_filesz - offset) return false;
      if (note.n_type == NT_GNU_BUILD_ID && note.n_namesz == 4 &&
          note.n_descsz == sizeof(supported_id) && memcmp(notes + offset, "GNU", 4) == 0 &&
          memcmp(notes + offset + name_size, supported_id, sizeof(supported_id)) == 0)
        return true;
      offset += name_size + data_size;
    }
  }
  return false;
}

[[nodiscard]] Backend inspect(uintptr_t address, size_t size, Mapping* mapping) {
  const int maps_fd = raw_sys::sys_openat_ro("/proc/self/./maps");
  if (maps_fd < 0) return Backend::Unknown;
  constexpr char translator[] = "/system_ext/bin/tango_translator";
  raw_sys::RawFileIdentity identity{};
  Elf64_Ehdr header{};
  const int fd = raw_sys::sys_openat_ro(translator, O_NOFOLLOW);
  const bool have_identity =
      fd >= 0 && raw_sys::sys_fstat_identity(fd, &identity) && identity.is_reg &&
      identity.uid == 0U &&
      raw_sys::sys_pread64(fd, &header, sizeof(header), 0U) ==
          static_cast<ssize_t>(sizeof(header)) &&
      memcmp(header.e_ident, ELFMAG, SELFMAG) == 0 && header.e_ident[EI_CLASS] == ELFCLASS64 &&
      header.e_ident[EI_DATA] == ELFDATA2LSB && header.e_machine == EM_AARCH64;
  const bool supported = have_identity && supported_translator(fd, header, identity.size);
  if (fd >= 0) (void)raw_sys::sys_close(fd);
  raw_sys::RawFileIdentity executable_identity{};
  Elf64_Ehdr executable_header{};
  const int executable = raw_sys::sys_openat_ro("/proc/self/./exe");
  const bool executable_read =
      executable >= 0 && raw_sys::sys_fstat_identity(executable, &executable_identity) &&
      raw_sys::sys_pread64(executable, &executable_header, sizeof(executable_header), 0U) ==
          static_cast<ssize_t>(sizeof(executable_header)) &&
      memcmp(executable_header.e_ident, ELFMAG, SELFMAG) == 0;
  if (executable >= 0) (void)raw_sys::sys_close(executable);
  const bool interpreter = executable_read && have_identity &&
                           executable_identity.dev == identity.dev &&
                           executable_identity.ino == identity.ino &&
                           executable_header.e_ident[EI_CLASS] == ELFCLASS64 &&
                           executable_header.e_machine == EM_AARCH64;
  const bool native = executable_read && executable_header.e_ident[EI_CLASS] == ELFCLASS32 &&
                      executable_header.e_machine == EM_ARM;

  bool translated = false;
  bool host_executable = false;
  bool ambiguous = false;
  bool found = false;
  bool found_private = false;
  Mapping coverage{};
  bool have_coverage = false;

  char rbuf[1024]{};
  size_t rpos = 0;
  size_t rlen = 0;
  bool complete = false;
  char line[2048];
  for (;;) {
    size_t out_len = 0;
    bool overflow_line = false;
    bool got_line = false;
    for (;;) {
      if (rpos == rlen) {
        const ssize_t n = raw_sys::sys_read(maps_fd, rbuf, sizeof(rbuf));
        if (n == 0) {
          complete = true;
          got_line = out_len != 0;
          break;
        }
        if (n < 0) {
          complete = false;
          got_line = false;
          break;
        }
        rpos = 0;
        rlen = static_cast<size_t>(n);
      }
      const char ch = rbuf[rpos++];
      if (ch == '\n') {
        got_line = true;
        break;
      }
      if (out_len + 1U < sizeof(line))
        line[out_len++] = ch;
      else
        overflow_line = true;
    }
    if (!got_line) break;
    line[out_len] = '\0';
    if (overflow_line) {
      ambiguous = true;
      continue;
    }
    const char* p = line;
    uint64_t begin = 0, end = 0, offset = 0, dev_maj = 0, dev_min = 0, inode = 0;
    if (!parse_hex_u64(p, &begin, &p) || *p != '-') {
      ambiguous = true;
      continue;
    }
    ++p;
    if (!parse_hex_u64(p, &end, &p) || *p != ' ' || begin >= end) {
      ambiguous = true;
      continue;
    }
    while (*p == ' ') ++p;
    char permissions[5]{};
    if (p[0] == '\0' || p[1] == '\0' || p[2] == '\0' || p[3] == '\0' || p[4] != ' ') {
      ambiguous = true;
      continue;
    }
    memcpy(permissions, p, 4U);
    p += 5U;
    while (*p == ' ') ++p;
    if (!parse_hex_u64(p, &offset, &p) || *p != ' ') {
      ambiguous = true;
      continue;
    }
    while (*p == ' ') ++p;
    if (!parse_hex_u64(p, &dev_maj, &p) || *p != ':') {
      ambiguous = true;
      continue;
    }
    ++p;
    if (!parse_hex_u64(p, &dev_min, &p) || *p != ' ') {
      ambiguous = true;
      continue;
    }
    while (*p == ' ') ++p;
    if (!parse_dec_u64(p, &inode, &p)) {
      ambiguous = true;
      continue;
    }
    while (*p == ' ') ++p;
    const char* path = p;

    host_executable |= begin > UINT32_MAX && permissions[2] == 'x';
    if (strncmp(path, translator, sizeof(translator) - 1) == 0) {
      const bool exact = path[sizeof(translator) - 1] == '\0';
      const bool matched = have_identity && inode == identity.ino &&
                           dev_maj == identity.dev_major && dev_min == identity.dev_minor;
      if (!exact || !matched || begin <= UINT32_MAX)
        ambiguous = true;
      else if (permissions[2] == 'x')
        translated = true;
    }
    if (end <= UINTPTR_MAX && (permissions[3] == 'p' || permissions[3] == 's') &&
        (permissions[2] == 'x' || permissions[0] == 'r')) {
      const uintptr_t b = static_cast<uintptr_t>(begin);
      const uintptr_t e = static_cast<uintptr_t>(end);
      const int prot = (permissions[0] == 'r' ? PROT_READ : 0) |
                       (permissions[1] == 'w' ? PROT_WRITE : 0) |
                       (permissions[2] == 'x' ? PROT_EXEC : 0);
      if (address >= b && address + size <= e) {
        mapping->begin = b;
        mapping->end = e;
        mapping->protection = prot;
        found = true;
        found_private = permissions[3] == 'p';
      }
      if (!have_coverage) {
        if (address >= b && address < e && (prot & PROT_EXEC) != 0) {
          coverage = {b, e, prot};
          have_coverage = true;
        }
      } else if (coverage.end == b && (prot & PROT_EXEC) != 0) {
        coverage.end = e;
      }
    }
  }
  (void)raw_sys::sys_close(maps_fd);
  const bool effective_native = native || (!executable_read && !translated && !host_executable);
  const bool covered_native = found || (!translated && have_coverage && address >= coverage.begin &&
                                        address + size <= coverage.end);
  if (!complete || ambiguous || !covered_native || (host_executable && !translated) ||
      (translated && (!found_private || !supported || !interpreter)) ||
      (!translated && !effective_native))
    return Backend::Unknown;
  if (!found && !translated) *mapping = coverage;
  return translated ? Backend::Tango : Backend::Native;
}
#endif

}  // namespace
}  // namespace sync_detail

bool instruction_sync_still_supported(const InstructionSyncPlan& plan) {
#if defined(__arm__) && defined(__ANDROID__)
  return plan.valid && (plan.backend != sync_detail::Backend::Tango || plan.allow_multithread ||
                        sync_detail::raw_one_thread_settled());
#else
  return plan.valid;
#endif
}

__attribute__((noinline)) bool prepare_instruction_sync(uintptr_t address, size_t size,
                                                        InstructionSyncPlan* plan,
                                                        bool allow_tango_multithread,
                                                        bool* concurrent_rejected_out) {
  if (concurrent_rejected_out != nullptr) *concurrent_rejected_out = false;
  if (plan == nullptr || size == 0 || address > UINTPTR_MAX - size) return false;
  *plan = {};
  plan->address = address;
  plan->size = size;
#if defined(__arm__) && defined(__ANDROID__)
  sync_detail::Mapping mapping{};
  plan->backend = sync_detail::inspect(address, size, &mapping);
  if (plan->backend == sync_detail::Backend::Unknown) return false;
  if (plan->backend == sync_detail::Backend::Tango) {
    plan->page_size = raw_sys::page_size();
    plan->protection = mapping.protection;
    plan->allow_multithread = allow_tango_multithread;
    const auto synchronizer =
        static_cast<SyncResult (*)(const InstructionSyncPlan&, SyncOperation, bool)>(
            synchronize_instruction_view);
    if (!sync_detail::transition_range(
            mapping, address, size, plan->page_size, reinterpret_cast<uintptr_t>(synchronizer),
            reinterpret_cast<uintptr_t>(__builtin_return_address(0)),
            reinterpret_cast<uintptr_t>(sync_detail::raw_call), &plan->page_begin))
      return false;
    // tango_translator v2.0.7 can abort in adjust_ctx_for_signal when async signals interrupt
    // active guest threads, so multithreaded quiesced sync requires explicit opt-in.
    if (!allow_tango_multithread && !sync_detail::raw_one_thread_settled()) {
      if (concurrent_rejected_out != nullptr) *concurrent_rejected_out = true;
      return false;
    }
  }
#else
  (void)allow_tango_multithread;
  plan->backend = sync_detail::Backend::Native;
#endif
  plan->valid = true;
  return true;
}

__attribute__((noinline)) SyncResult synchronize_instruction_view(const InstructionSyncPlan& plan,
                                                                  SyncOperation operation,
                                                                  bool already_quiesced) {
  if (!plan.valid || plan.size == 0 || plan.address > UINTPTR_MAX - plan.size)
    return SyncResult::Indeterminate;
#if defined(__arm__) && defined(__ANDROID__)
  if (plan.backend == sync_detail::Backend::Tango && operation != SyncOperation::Prepare) {
    const bool multithread_ok = already_quiesced && plan.allow_multithread;
    if (!multithread_ok && !sync_detail::raw_one_thread()) return SyncResult::Indeterminate;
    uint64_t previous = 0;
    constexpr uint64_t kSyncFaultMask =
        (uint64_t{1} << (SIGSEGV - 1)) | (uint64_t{1} << (SIGBUS - 1)) |
        (uint64_t{1} << (SIGILL - 1)) | (uint64_t{1} << (SIGFPE - 1)) |
        (uint64_t{1} << (SIGTRAP - 1)) | (uint64_t{1} << (SIGABRT - 1));
    const uint64_t blocked = ~kSyncFaultMask;
    if (sync_detail::raw_call(175, 0, reinterpret_cast<uintptr_t>(&blocked),
                              reinterpret_cast<uintptr_t>(&previous), sizeof(blocked)) != 0)
      return SyncResult::Indeterminate;
    int refresh_prot = plan.protection;
    sync_detail::Mapping live_map{};
    if (sync_detail::inspect(plan.address, plan.size, &live_map) == sync_detail::Backend::Tango) {
      refresh_prot = live_map.protection;
    }
    const long refreshed =
        sync_detail::raw_call(125, plan.page_begin, plan.page_size, refresh_prot);
    const long flushed =
        refreshed == 0 ? sync_detail::raw_call(0x0f0002, plan.address, plan.address + plan.size, 0)
                       : -1;
    const long unblocked =
        sync_detail::raw_call(175, 2, reinterpret_cast<uintptr_t>(&previous), 0, sizeof(previous));
    return refreshed == 0 && flushed == 0 && unblocked == 0 ? SyncResult::Confirmed
                                                            : SyncResult::Indeterminate;
  }
  return sync_detail::raw_call(0x0f0002, plan.address, plan.address + plan.size, 0) == 0
             ? SyncResult::Confirmed
             : SyncResult::Indeterminate;
#else
  (void)operation;
  (void)already_quiesced;
  // On execute-only (--xp) pages on ARM64 cores without CTR_EL0.DIC, DC CVAU inside
  // __builtin___clear_cache faults unless PROT_READ was held during cache maintenance.
  (void)sig_guard::ensure_installed();
  bool cache_ok = false;
  const bool flushed = sig_guard::guarded_run_no_plt([&]() noexcept {
    cache_ok = raw_sys::raw_flush_icache_range(plan.address, plan.address + plan.size);
  });
  return (flushed && cache_ok) ? SyncResult::Confirmed : SyncResult::Indeterminate;
#endif
}

SyncResult synchronize_instruction_view(uintptr_t address, size_t size, SyncOperation operation) {
  if (operation != SyncOperation::Prepare || size == 0 || address > UINTPTR_MAX - size)
    return SyncResult::Indeterminate;
  InstructionSyncPlan plan{};
  plan.address = address;
  plan.size = size;
  plan.backend = sync_detail::Backend::Native;
  plan.valid = true;
  return synchronize_instruction_view(plan, operation);
}

}  // namespace yukiihook
