// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_BOUNDS_HPP_
#define YUKIIHOOK_SRC_INTERNAL_BOUNDS_HPP_

#include <elf.h>
#include <link.h>
#include <sys/mman.h>
#include <unistd.h>

#include <atomic>
#include <cstddef>
#include <cstdint>

#include "internal/zero_tls.hpp"
#include "yukiihook.h"

#if defined(__aarch64__) && !defined(PROT_BTI)
#define PROT_BTI 0x10
#endif

#ifndef PT_GNU_EH_FRAME
#define PT_GNU_EH_FRAME 0x6474e550U
#endif
#ifndef PT_ARM_EXIDX
#define PT_ARM_EXIDX 0x70000001U
#endif
#ifndef STT_GNU_IFUNC
#define STT_GNU_IFUNC 10
#endif
#ifndef STO_AARCH64_VARIANT_PCS
#define STO_AARCH64_VARIANT_PCS 0x80
#endif

#pragma GCC visibility push(hidden)

namespace yukiihook {

namespace image_provider_detail {

class AmbientOpScope {
 public:
  explicit AmbientOpScope(const yukiihook_c_image_view* view = nullptr) noexcept;
  AmbientOpScope(const AmbientOpScope&) = delete;
  AmbientOpScope& operator=(const AmbientOpScope&) = delete;
  ~AmbientOpScope();

  void set_view(const yukiihook_c_image_view* view) noexcept { view_ = view; }
  [[nodiscard]] const yukiihook_c_image_view* view() const noexcept { return view_; }
  [[nodiscard]] const AmbientOpScope* prev() const noexcept { return prev_; }
  void defer_release(uint64_t token) noexcept;

 private:
  static constexpr size_t kInlineCap = 16U;
  AmbientOpScope* prev_ = nullptr;
  AmbientOpScope** slot_ = nullptr;
  const yukiihook_c_image_view* view_ = nullptr;
  uint64_t deferred_releases_[kInlineCap]{};
  size_t deferred_count_ = 0U;
  uint64_t* deferred_overflow_ = nullptr;
  size_t deferred_overflow_count_ = 0U;
  size_t deferred_overflow_cap_ = 0U;
};

class ScopedProvider {
 public:
  ScopedProvider() noexcept = default;
  ScopedProvider(const ScopedProvider&) = delete;
  ScopedProvider& operator=(const ScopedProvider&) = delete;
  ~ScopedProvider() noexcept { release(); }

  [[nodiscard]] bool acquire(bool reserve_lease = false,
                             bool* provider_active_out = nullptr) noexcept;
  void release() noexcept;
  [[nodiscard]] const yukiihook_c_image_provider& table() const noexcept { return table_; }

 private:
  yukiihook_c_image_provider table_{};
  bool acquired_ = false;
};

void sanitize_after_fork_child(pid_t parent_tid = 0) noexcept;
void add_surviving_leases_after_fork(uint32_t count) noexcept;
[[nodiscard]] bool current_thread_in_provider() noexcept;
[[nodiscard]] int32_t set_provider(const yukiihook_c_image_provider* provider) noexcept;
[[nodiscard]] bool has_provider() noexcept;
[[nodiscard]] AmbientOpScope* current_ambient_op_scope() noexcept;
[[nodiscard]] bool find_by_address(uintptr_t address, yukiihook_c_image_view* out_view) noexcept;
[[nodiscard]] bool find_by_address_copy_name(uintptr_t address, yukiihook_c_image_view* out_view,
                                             char* name_buf, size_t name_cap) noexcept;
[[nodiscard]] bool acquire_lease(uint64_t instance_token, uint64_t namespace_id,
                                 uint64_t* out_lease) noexcept;
[[nodiscard]] bool try_acquire_lease_if_supported(uint64_t instance_token, uint64_t namespace_id,
                                                  uint64_t* out_lease) noexcept;
void release_lease(uint64_t lease_token) noexcept;
[[nodiscard]] int32_t trim_idle_tls(bool single_threaded) noexcept;

}  // namespace image_provider_detail

struct TargetBounds {
  size_t vma_remaining = 0;
  size_t symbol_size = 0;
  uintptr_t symbol_start = 0;
  uint64_t provider_instance_token = 0;
  uint64_t provider_namespace_id = 0;
  bool have_vma = false;
  bool have_symbol_size = false;
  bool have_exact_symbol_size = false;
  bool have_symbol_start = false;
  bool is_special_mapping = false;
  bool is_variant_pcs = false;
  bool has_lsda = false;
};

enum class GcsMode : uint8_t {
  kDisabled = 0,
  kEnabledStrict = 1,
  kEnabledWithPush = 2,
};

namespace bounds_detail {

inline constexpr uint64_t kProcmapQueryCoveringOrNextVma = 0x20ULL;

[[nodiscard]] std::atomic<int>& procmap_support_state() noexcept;

class RawProcReader {
 public:
  explicit RawProcReader(const char* path) noexcept;
  RawProcReader(const RawProcReader&) = delete;
  RawProcReader& operator=(const RawProcReader&) = delete;
  ~RawProcReader();

  [[nodiscard]] bool valid() const noexcept { return fd_ >= 0; }
  [[nodiscard]] int fd() const noexcept { return fd_; }
  [[nodiscard]] bool next_line(char* out, size_t out_cap) noexcept;

 private:
  int fd_ = -1;
  char buf_[2048];
  size_t pos_ = 0;
  size_t len_ = 0;
};

struct ParsedVma {
  uintptr_t begin = 0;
  uintptr_t end = 0;
  uint64_t offset = 0;
  uint32_t dev_major = 0;
  uint32_t dev_minor = 0;
  uint64_t inode = 0;
  int prot = 0;
  bool is_private = false;
  bool is_deleted = false;
  char path[1024];

  ParsedVma() noexcept { path[0] = '\0'; }
  void reset_fields() noexcept;
};

struct VmaRange {
  uintptr_t begin = 0;
  uintptr_t end = 0;
};

[[nodiscard]] bool parse_hex_u64(const char* p, uint64_t* val_out, const char** next_out) noexcept;
[[nodiscard]] bool parse_dec_u64(const char* p, uint64_t* val_out, const char** next_out) noexcept;
[[nodiscard]] bool parse_hex_uintptr(const char* p, uintptr_t* val_out,
                                     const char** next_out) noexcept;
[[nodiscard]] bool parse_hex_range(const char* line, uintptr_t* start_out, uintptr_t* end_out,
                                   const char** rest_out) noexcept;
[[nodiscard]] bool parse_maps_range_perms(const char* line, uintptr_t* start_out,
                                          uintptr_t* end_out, char perms_out[5]) noexcept;
[[nodiscard]] bool verify_fd_matches_vma(int fd, const ParsedVma& vma) noexcept;
[[nodiscard]] bool parse_maps_full_line(const char* line, ParsedVma* out) noexcept;
[[nodiscard]] bool procmap_query_vma(int maps_fd, uintptr_t query_addr, uint64_t query_flags,
                                     ParsedVma* out, bool* ioctl_supported) noexcept;
[[nodiscard]] bool query_covering_vma(uintptr_t addr, ParsedVma* out) noexcept;
[[nodiscard]] bool cached_main_exe_path(uintptr_t probe_addr, char* out, size_t cap) noexcept;
void sanitize_after_fork_child() noexcept;

[[nodiscard]] bool ptr_in_vmas(const VmaRange* vmas, size_t count, uintptr_t addr,
                               size_t size) noexcept;
[[nodiscard]] size_t vma_tail_from(const VmaRange* vmas, size_t count, uintptr_t addr) noexcept;
[[nodiscard]] size_t gnu_hash_sym_count(const VmaRange* vmas, size_t vma_count,
                                        uintptr_t gnu_hash_addr) noexcept;
#if defined(__aarch64__) && !YUKIIHOOK_ENABLE_SIG_GUARD
[[nodiscard]] bool readable_mapping_without_mte_range(uintptr_t address, uintptr_t* begin_out,
                                                      uintptr_t* end_out,
                                                      bool* non_mte_readable_out) noexcept;
[[nodiscard]] bool readable_mapping_without_mte(uintptr_t address) noexcept;
#endif
[[nodiscard]] bool exec_addr_readable(uintptr_t address, size_t size = 4U) noexcept;

[[nodiscard]] bool read_uleb128(const VmaRange* vmas, size_t vma_count, uintptr_t* cursor,
                                uint64_t* value_out) noexcept;
[[nodiscard]] bool read_sleb128(const VmaRange* vmas, size_t vma_count, uintptr_t* cursor,
                                int64_t* value_out) noexcept;
[[nodiscard]] bool read_eh_encoded(const VmaRange* vmas, size_t vma_count, uintptr_t* cursor,
                                   uint8_t enc, uintptr_t datarel_base, uintptr_t* value_out,
                                   bool apply_base = true, bool zero_is_null = false) noexcept;
void parse_fde_bounds(const VmaRange* vmas, size_t vma_count, uintptr_t fde_addr,
                      uintptr_t hdr_addr, uintptr_t target_addr, size_t* exact_size,
                      size_t* next_gap, bool* has_lsda_out = nullptr,
                      uintptr_t* containing_start_out = nullptr, size_t entry_prefix_bytes = 0U,
                      bool* matched_out = nullptr) noexcept;

[[nodiscard]] bool are_dyn_ptrs_relocated(const VmaRange* vmas, size_t vma_count,
                                          uintptr_t load_bias, const ElfW(Phdr) * phdrs,
                                          size_t phnum, uintptr_t raw_symtab, uintptr_t raw_strtab,
                                          uintptr_t raw_hash = 0U,
                                          uintptr_t raw_gnu_hash = 0U) noexcept;
[[nodiscard]] size_t bound_hashless_dynsym_count(const VmaRange* vmas, size_t vma_count,
                                                 size_t dyn_count, bool dyn_relocated,
                                                 uintptr_t load_bias, uintptr_t dyn_addr,
                                                 uintptr_t symtab_addr, size_t syment,
                                                 size_t str_limit, size_t max_vma_syms) noexcept;

#if defined(__aarch64__)
[[nodiscard]] bool parse_phdrs_bti_property(uintptr_t load_bias, const ElfW(Phdr) * phdrs,
                                            size_t phnum, const VmaRange* vmas, size_t vma_count,
                                            bool* has_bti_out) noexcept;
#endif

}  // namespace bounds_detail

#if defined(__aarch64__)
namespace anon_bti_registry {
void sanitize_after_fork_child() noexcept;
void record(uintptr_t addr, size_t size) noexcept;
void remove(uintptr_t addr) noexcept;
[[nodiscard]] bool contains(uintptr_t target) noexcept;
}  // namespace anon_bti_registry
#endif

[[nodiscard]] inline uintptr_t strip_pac_insn_ptr(uintptr_t ptr) noexcept {
#if defined(__aarch64__)
  if (ptr == 0U) return 0U;
  __asm__ volatile(
      "mov x30, %0\n\t"
      "hint #7\n\t"
      "mov %0, x30\n\t"
      : "+r"(ptr)
      :
      : "x30");
#if defined(__linux__)
  ptr &= 0x00ffffffffffffffULL;
#endif
  return ptr;
#else
  return ptr;
#endif
}

[[nodiscard]] bool within_page(uintptr_t address, size_t size) noexcept;
[[nodiscard]] bool page_range_executable(uintptr_t address, size_t size) noexcept;
[[nodiscard]] bool hook_ranges_overlap(uintptr_t first, size_t first_size, uintptr_t second,
                                       size_t second_size) noexcept;
[[nodiscard]] bool single_threaded_process() noexcept;
[[nodiscard]] bool is_special_mapping_path(const char* path) noexcept;
void query_target_bounds(uintptr_t target_addr, TargetBounds* out,
                         bool allow_blocking = true) noexcept;
[[nodiscard]] bool discard_cow_patch_pages_builtin(uintptr_t address, const void* patched,
                                                   const void* saved, size_t patch_size,
                                                   bool* indeterminate_out = nullptr) noexcept;

#if defined(__aarch64__)
[[nodiscard]] int trampoline_protection() noexcept;
[[nodiscard]] bool target_page_is_bti_guarded(uintptr_t target) noexcept;
[[nodiscard]] bool page_preserve_prot_bti(uintptr_t target, bool allow_provider = true) noexcept;
[[nodiscard]] inline uint32_t entry_landing(uint32_t instruction) noexcept {
  if (instruction == 0xd503245fU || instruction == 0xd503249fU || instruction == 0xd50324dfU) {
    return instruction;
  }
  return 0xd50324dfU;
}
#endif

void set_gcs_override_for_test(int state) noexcept;
void set_pauth_lr_override_for_test(int state) noexcept;
[[nodiscard]] bool process_pauth_lr_enabled() noexcept;
[[nodiscard]] GcsMode process_gcs_mode() noexcept;
[[nodiscard]] inline bool process_gcs_enabled() noexcept {
  return process_gcs_mode() != GcsMode::kDisabled;
}

#if defined(__arm__)
[[nodiscard]] uint32_t arm32_vfp_mode() noexcept;
[[nodiscard]] inline bool arm32_has_vfpd32() noexcept { return arm32_vfp_mode() >= 2U; }
#endif

}  // namespace yukiihook

#pragma GCC visibility pop

#endif  // YUKIIHOOK_SRC_INTERNAL_BOUNDS_HPP_
