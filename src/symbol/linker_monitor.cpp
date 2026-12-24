// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "symbol/symbol_internal.hpp"

#if YUKIIHOOK_ENABLE_SYMBOL_HOOK

#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <sys/auxv.h>
#if defined(__ANDROID__)
#include <sys/system_properties.h>
#endif

#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <type_traits>
#include <utility>

#if defined(__arm__)
#include "internal/arm32_deflector.hpp"
#endif
#include "internal/bounds.hpp"
#include "internal/fork_guard.hpp"
#include "internal/patch_backend.hpp"
#include "internal/pool.hpp"
#include "internal/raw_sys.hpp"
#include "internal/sym_cache.hpp"
#include "internal/system_phdr.hpp"
#include "internal/zero_tls.hpp"
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
#include "internal/x64_carrier.hpp"
#include "internal/x64_source.hpp"
#endif
#if YUKIIHOOK_ARCH_X64
#include "internal/x64_inline.hpp"
#endif
#if YUKIIHOOK_ARCH_X86
#include "internal/x86_inline.hpp"
#endif

#pragma GCC visibility push(hidden)

namespace yukiihook::detail::symbol_internal {

namespace {

[[nodiscard]] bool compute_phdr_table_hash(const void* phdr_ptr, size_t phnum,
                                           uint64_t* hash_out) noexcept {
  if (hash_out != nullptr) *hash_out = 0ULL;
  if (phdr_ptr == nullptr || phnum == 0U || phnum > 64U || hash_out == nullptr) return false;
  ElfW(Phdr) local[64]{};
  const size_t bytes = phnum * sizeof(ElfW(Phdr));
  if (!sig_guard::safe_read_bytes(reinterpret_cast<uintptr_t>(phdr_ptr), local, bytes)) {
    return false;
  }
  uint64_t h = 14695981039346656037ULL;
  const auto* raw = reinterpret_cast<const uint8_t*>(local);
  for (size_t i = 0U; i != bytes; ++i) {
    h ^= static_cast<uint64_t>(raw[i]);
    h *= 1099511628211ULL;
  }
  *hash_out = h;
  return true;
}

void copy_bounded_image_name(char (&dst)[256], const char* src) noexcept {
  dst[0] = '\0';
  if (src == nullptr || src[0] == '\0') return;
  size_t len = strlen(src);
  if (len >= sizeof(dst)) len = sizeof(dst) - 1U;
  memcpy(dst, src, len);
  dst[len] = '\0';
}

void compute_phdr_span(uintptr_t load_bias, const ElfW(Phdr) * phdrs, size_t phnum,
                       uintptr_t* base_out, uintptr_t* end_out) noexcept {
  uintptr_t min_addr = UINTPTR_MAX;
  uintptr_t max_addr = 0U;
  if (phdrs != nullptr && phnum > 0U && phnum <= 64U) {
    (void)sig_guard::guarded_run([&]() noexcept {
      for (size_t i = 0U; i != phnum; ++i) {
        if (phdrs[i].p_type == PT_LOAD && phdrs[i].p_memsz != 0U) {
          const uintptr_t b = load_bias + static_cast<uintptr_t>(phdrs[i].p_vaddr);
          const uintptr_t e = b + static_cast<uintptr_t>(phdrs[i].p_memsz);
          if (b < e) {
            if (b < min_addr) min_addr = b;
            if (e > max_addr) max_addr = e;
          }
        }
      }
    });
  }
  if (min_addr < max_addr) {
    const size_t ps = raw_sys::page_size();
    if (ps != 0U && max_addr <= UINTPTR_MAX - (ps - 1U)) {
      max_addr = (max_addr + ps - 1U) & ~(ps - 1U);
    }
    if (base_out != nullptr) *base_out = min_addr;
    if (end_out != nullptr) *end_out = max_addr;
  }
}

struct DlOwnerResult {
  uintptr_t bias = 0U;
  uintptr_t base = 0U;
  uintptr_t end = 0U;
  const void* phdr = nullptr;
  size_t phnum = 0U;
  char name[256]{};
  bool found = false;
};

[[nodiscard]] bool find_dl_owner_by_addr(uintptr_t target_addr, DlOwnerResult* out) noexcept {
  struct DlOwnerCtx {
    uintptr_t target;
    DlOwnerResult* res;
  } dctx{target_addr, out};
  (void)system_phdr::iterate(
      [](struct dl_phdr_info* info, size_t, void* raw) -> int {
        auto* c = static_cast<DlOwnerCtx*>(raw);
        if (info == nullptr || info->dlpi_phdr == nullptr || info->dlpi_phnum == 0U ||
            info->dlpi_phnum > 64U) {
          return 0;
        }
        const uintptr_t bias = static_cast<uintptr_t>(info->dlpi_addr);
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
        if (x64_carrier::is_carrier_phdr_image(bias, info->dlpi_phdr, info->dlpi_phnum)) return 0;
#endif
        bool in_seg = false;
        for (size_t i = 0U; i != info->dlpi_phnum; ++i) {
          const ElfW(Phdr) & ph = info->dlpi_phdr[i];
          if (ph.p_type != PT_LOAD || ph.p_memsz == 0U) continue;
          const uintptr_t b = bias + static_cast<uintptr_t>(ph.p_vaddr);
          const uintptr_t e = b + static_cast<uintptr_t>(ph.p_memsz);
          if (b < e && c->target >= b && c->target < e) {
            in_seg = true;
            break;
          }
        }
        if (!in_seg) return 0;
        uintptr_t min_a = UINTPTR_MAX;
        uintptr_t max_a = 0U;
        compute_phdr_span(bias, info->dlpi_phdr, info->dlpi_phnum, &min_a, &max_a);
        if (min_a >= max_a) return 0;
        c->res->bias = bias;
        c->res->base = min_a;
        c->res->end = max_a;
        c->res->phdr = info->dlpi_phdr;
        c->res->phnum = info->dlpi_phnum;
        copy_bounded_image_name(c->res->name, info->dlpi_name);
        c->res->found = true;
        return 1;
      },
      &dctx);
  return out->found;
}

}  // namespace

void snapshot_vma_identity(uintptr_t addr, bool* have_out, uint64_t* inode_out,
                           uint32_t* dev_major_out, uint32_t* dev_minor_out,
                           uint64_t* file_off_out) noexcept {
  *have_out = false;
  *inode_out = 0ULL;
  *dev_major_out = 0U;
  *dev_minor_out = 0U;
  *file_off_out = 0ULL;
  const uintptr_t clean = clean_code_address(addr);
  if (clean == 0U) return;
  bounds_detail::ParsedVma vma{};
  if (!bounds_detail::query_covering_vma(clean, &vma) || (vma.prot & PROT_EXEC) == 0) {
    return;
  }
  *have_out = true;
  *inode_out = vma.inode;
  *dev_major_out = vma.dev_major;
  *dev_minor_out = vma.dev_minor;
  *file_off_out = vma.offset + static_cast<uint64_t>(clean - vma.begin);
}

[[nodiscard]] bool verify_live_mapping_identity(uintptr_t addr, bool have_vma_id,
                                                uint64_t exp_inode, uint32_t exp_dev_major,
                                                uint32_t exp_dev_minor, uint64_t exp_file_off,
                                                const void* exp_phdr, size_t exp_phnum,
                                                bool have_phdr_hash,
                                                uint64_t exp_phdr_hash) noexcept {
  const uintptr_t clean = clean_code_address(addr);
  if (clean == 0U) return false;
  bounds_detail::ParsedVma vma{};
  if (!bounds_detail::query_covering_vma(clean, &vma) || (vma.prot & PROT_EXEC) == 0) {
    return false;
  }
  if (have_vma_id) {
    const uint64_t cur_file_off = vma.offset + static_cast<uint64_t>(clean - vma.begin);
    if (vma.inode != exp_inode || vma.dev_major != exp_dev_major ||
        vma.dev_minor != exp_dev_minor) {
      return false;
    }
    if (exp_inode != 0ULL && cur_file_off != exp_file_off) {
      return false;
    }
  }
  if (have_phdr_hash && exp_phdr != nullptr && exp_phnum != 0U) {
    uint64_t cur_hash = 0ULL;
    if (!compute_phdr_table_hash(exp_phdr, exp_phnum, &cur_hash) || cur_hash != exp_phdr_hash) {
      return false;
    }
  }
  return true;
}

void release_pending_batch_leases(PendingResolveItem* items, size_t count) noexcept {
  if (items == nullptr) return;
  for (size_t i = 0U; i != count; ++i) {
    if (items[i].lease_token != 0ULL) {
      image_provider_detail::release_lease(items[i].lease_token);
      items[i].lease_token = 0ULL;
    }
  }
}

void fill_pending_item_from_entry(PendingResolveItem& dst,
                                  const yukiihook_c_symbol_hook& e) noexcept {
  dst = {};
  dst.id = e.id;
  memcpy(dst.lib_name, e.lib_name, sizeof(dst.lib_name));
  memcpy(dst.sym_name, e.sym_name, sizeof(dst.sym_name));
  memcpy(dst.sym_version, e.sym_version, sizeof(dst.sym_version));
  dst.has_sym_version = e.has_sym_version;
  dst.resolve_flags = e.resolve_flags;
}

namespace {

bool update_item_owner_by_addr(PendingResolveItem& item, uintptr_t raw_addr,
                               const yukiihook_c_image_provider* prov) noexcept {
  if (prov != nullptr && prov->find_by_address != nullptr) {
    yukiihook_c_image_view fview{};
    fview.struct_size = sizeof(fview);
    if (prov->find_by_address(prov->context, raw_addr, &fview) != 0 &&
        fview.struct_size == sizeof(fview) && fview.mapping_size != 0U) {
      if ((fview.flags & YUKIIHOOK_C_IMAGE_FLAG_CLOSING) != 0U) return false;
      item.dso_load_bias = fview.load_bias;
      item.dso_base = fview.mapping_start;
      item.dso_end = fview.mapping_start + fview.mapping_size;
      item.dso_phdr = fview.program_headers;
      item.dso_phnum = fview.program_header_count;
      item.dso_image_flags = fview.flags;
      copy_bounded_image_name(item.dso_image_name, fview.name);
      item.instance_token = fview.instance_token;
      item.namespace_id = fview.namespace_id;
      return true;
    }
  }
  DlOwnerResult dctx{};
  if (find_dl_owner_by_addr(raw_addr, &dctx)) {
    item.dso_load_bias = dctx.bias;
    item.dso_base = dctx.base;
    item.dso_end = dctx.end;
    item.dso_phdr = dctx.phdr;
    item.dso_phnum = dctx.phnum;
    item.dso_image_flags = YUKIIHOOK_C_IMAGE_FLAG_FILE_BACKED | YUKIIHOOK_C_IMAGE_FLAG_SYSTEM;
    memcpy(item.dso_image_name, dctx.name, sizeof(item.dso_image_name));
    item.instance_token = 0U;
    item.namespace_id = 0U;
    return true;
  }
  return false;
}

void resolve_item_against_view(PendingResolveItem& item, const yukiihook_c_image_view& view,
                               const yukiihook_c_image_provider* prov) noexcept {
  if (item.resolved_addr != nullptr || item.unhookable_raw_ifunc) return;
  if ((view.flags & YUKIIHOOK_C_IMAGE_FLAG_CLOSING) != 0U) return;
  if (view.instance_token != 0U && (item.resolve_flags & YUKIIHOOK_C_RESOLVE_PROVIDER) == 0U) {
    return;
  }
  const bool can_use_elf_tables = view.program_headers != nullptr &&
                                  view.program_header_count != 0U &&
                                  (item.resolve_flags & kElfTableResolveFlags) != 0U;
  const bool can_use_provider_lookup = prov != nullptr && prov->lookup_symbol != nullptr &&
                                       view.instance_token != 0U &&
                                       (item.resolve_flags & YUKIIHOOK_C_RESOLVE_PROVIDER) != 0U;
  if (!can_use_elf_tables && !can_use_provider_lookup) return;
  if (!elf_sym::match_dso_name(view.name, item.lib_name)) return;
  item.dso_found = true;
  item.dso_load_bias = view.load_bias;
  item.dso_base = view.mapping_start;
  item.dso_end = view.mapping_start + view.mapping_size;
  item.dso_phdr = view.program_headers;
  item.dso_phnum = view.program_header_count;
  item.dso_image_flags = view.flags;
  copy_bounded_image_name(item.dso_image_name, view.name);
  item.instance_token = view.instance_token;
  item.namespace_id = view.namespace_id;
  const char* req_ver = item.has_sym_version ? item.sym_version : nullptr;

  if (can_use_elf_tables) {
    elf_sym::ResolvedSymbol sym{};
    if (elf_sym::resolve_in_loaded_image(view.load_bias,
                                         static_cast<const ElfW(Phdr)*>(view.program_headers),
                                         view.program_header_count, view.name, item.sym_name,
                                         req_ver, item.resolve_flags, &sym) &&
        sym.address != nullptr) {
      if (sym.is_ifunc && (item.resolve_flags & YUKIIHOOK_C_RESOLVE_EVAL_IFUNC) == 0U) {
        item.unhookable_raw_ifunc = true;
        item.resolved_addr = sym.address;
        return;
      }
      item.resolved_addr = sym.address;
      item.sym_size = sym.symbol_size;
      if (sym.dso_base < sym.dso_end) {
        item.dso_base = sym.dso_base;
        item.dso_end = sym.dso_end;
        const size_t ps = raw_sys::page_size();
        if (ps != 0U && item.dso_end <= UINTPTR_MAX - (ps - 1U)) {
          item.dso_end = (item.dso_end + ps - 1U) & ~(ps - 1U);
        }
      }
      const uintptr_t raw = clean_code_address(reinterpret_cast<uintptr_t>(sym.address));
      if (item.dso_base >= item.dso_end || raw < item.dso_base || raw >= item.dso_end) {
        if (!update_item_owner_by_addr(item, raw, prov)) {
          item.target_is_anonymous = true;
        }
      }
      return;
    }
  }
  if (can_use_provider_lookup) {
    void* addr = nullptr;
    size_t sz = 0U;
    if (prov->lookup_symbol(prov->context, view.instance_token, view.namespace_id, item.sym_name,
                            req_ver, &addr, &sz) != 0 &&
        addr != nullptr) {
      const uintptr_t raw = clean_code_address(reinterpret_cast<uintptr_t>(addr));
      if (item.dso_base >= item.dso_end || raw < item.dso_base || raw >= item.dso_end) {
        if (!update_item_owner_by_addr(item, raw, prov)) {
          bounds_detail::ParsedVma vma{};
          if (!bounds_detail::query_covering_vma(raw, &vma) || (vma.prot & PROT_EXEC) == 0) {
            return;
          }
          item.dso_base = 0U;
          item.dso_end = 0U;
          item.dso_phdr = nullptr;
          item.dso_phnum = 0U;
          item.instance_token = 0U;
          item.namespace_id = 0U;
          item.target_is_anonymous = true;
        }
      }
      item.resolved_addr = addr;
      item.sym_size = sz;
    }
  }
}

void finalize_pending_batch_pins(PendingResolveItem* items, size_t count) noexcept {
  for (size_t i = 0U; i != count; ++i) {
    PendingResolveItem& item = items[i];
    if (item.resolved_addr == nullptr || item.unhookable_raw_ifunc) continue;
    if (item.instance_token != 0U) {
      uint64_t lease = 0ULL;
      if (!image_provider_detail::try_acquire_lease_if_supported(item.instance_token,
                                                                 item.namespace_id, &lease)) {
        item = {};
        continue;
      }
      item.lease_token = lease;
    } else {
      const uintptr_t raw = clean_code_address(reinterpret_cast<uintptr_t>(item.resolved_addr));
      snapshot_vma_identity(raw, &item.have_vma_id, &item.vma_inode, &item.vma_dev_major,
                            &item.vma_dev_minor, &item.vma_file_offset);
      if (!item.have_vma_id) {
        item.resolved_addr = nullptr;
        item.dso_found = false;
        continue;
      }
      item.have_phdr_hash = compute_phdr_table_hash(item.dso_phdr, item.dso_phnum, &item.phdr_hash);
    }
  }
}

struct ActiveMappedBatch {
  ActiveMappedCheck* items = nullptr;
  size_t count = 0;
};

int dl_check_mapped_cb(struct dl_phdr_info* info, size_t, void* data) {
  auto* batch = static_cast<ActiveMappedBatch*>(data);
  if (info == nullptr || info->dlpi_phdr == nullptr || batch == nullptr || batch->items == nullptr)
    return 0;
  uintptr_t min_addr = UINTPTR_MAX;
  uintptr_t max_addr = 0;
  compute_phdr_span(static_cast<uintptr_t>(info->dlpi_addr), info->dlpi_phdr, info->dlpi_phnum,
                    &min_addr, &max_addr);
  if (min_addr >= max_addr) return 0;
  for (size_t i = 0; i != batch->count; ++i) {
    ActiveMappedCheck& item = batch->items[i];
    if (item.still_mapped || item.instance_token != 0U) continue;
    const bool phdr_ok = item.dso_phdr == nullptr ||
                         (info->dlpi_phdr == item.dso_phdr && info->dlpi_phnum == item.dso_phnum);
    const uintptr_t raw = clean_code_address(reinterpret_cast<uintptr_t>(item.resolved_addr));
    if (min_addr == item.dso_base && max_addr == item.dso_end && phdr_ok &&
        (item.target_is_anonymous || (raw >= min_addr && raw < max_addr))) {
      item.still_mapped = true;
    }
  }
  return 0;
}

[[nodiscard]] bool is_android_linker_path(const char* path) noexcept {
  if (path == nullptr || path[0] != '/') return false;
  const char* slash = strrchr(path, '/');
  const char* base = slash != nullptr ? (slash + 1) : path;
  return strcmp(base, "linker") == 0 || strcmp(base, "linker64") == 0 ||
         strcmp(base, "linker_asan") == 0 || strcmp(base, "linker_asan64") == 0;
}

}  // namespace

void resolve_pending_batch(PendingResolveItem* items, size_t count, bool allow_provider) noexcept {
  if (items == nullptr || count == 0U) return;

  if (allow_provider) {
    image_provider_detail::ScopedProvider prov_guard;
    if (prov_guard.acquire() && prov_guard.table().iterate_images != nullptr) {
      const yukiihook_c_image_provider& prov = prov_guard.table();
      struct ProvViewSnap {
        uint32_t flags = 0U;
        uint64_t instance_token = 0U;
        uint64_t namespace_id = 0U;
        uintptr_t load_bias = 0U;
        uintptr_t mapping_start = 0U;
        size_t mapping_size = 0U;
        const void* raw_phdr = nullptr;
        ElfW(Phdr) phdrs[64] {};
        size_t phnum = 0U;
        bool copied_phdrs = false;
        char name[1024]{};
      };
      constexpr size_t kInlineSnaps = 1U;
      ProvViewSnap inline_snaps[kInlineSnaps]{};
      ProvViewSnap* snaps = inline_snaps;
      size_t snap_count = 0U;
      size_t snap_cap = kInlineSnaps;
      bool heap_snaps = false;

      struct ProvSnapCtx {
        PendingResolveItem* items;
        size_t item_count;
        ProvViewSnap** snaps;
        size_t* count;
        size_t* cap;
        bool* heap;
      } sctx{items, count, &snaps, &snap_count, &snap_cap, &heap_snaps};

      (void)prov.iterate_images(
          prov.context,
          [](const yukiihook_c_image_view* view, void* raw) -> int {
            if (view == nullptr || view->struct_size < sizeof(*view) ||
                (view->flags & YUKIIHOOK_C_IMAGE_FLAG_CLOSING) != 0U) {
              return 0;
            }
            auto* c = static_cast<ProvSnapCtx*>(raw);
            bool matches_any = false;
            for (size_t i = 0U; i != c->item_count; ++i) {
              const PendingResolveItem& item = c->items[i];
              if (item.resolved_addr != nullptr || item.unhookable_raw_ifunc) continue;
              if ((item.resolve_flags & YUKIIHOOK_C_RESOLVE_PROVIDER) == 0U) continue;
              if (elf_sym::match_dso_name(view->name, item.lib_name)) {
                matches_any = true;
                break;
              }
            }
            if (!matches_any) return 0;
            if (*c->count == *c->cap) {
              const size_t new_cap = *c->cap == 1U ? 16U : *c->cap * 2U;
              if (new_cap > 4096U) return 1;
              auto* grown =
                  static_cast<ProvViewSnap*>(arena::alloc_bytes(new_cap * sizeof(ProvViewSnap)));
              if (grown == nullptr) return 1;
              memcpy(grown, *c->snaps, (*c->count) * sizeof(ProvViewSnap));
              if (*c->heap) arena::free_bytes(*c->snaps);
              *c->snaps = grown;
              *c->cap = new_cap;
              *c->heap = true;
            }
            ProvViewSnap& dst = (*c->snaps)[(*c->count)++];
            dst = {};
            dst.flags = view->flags;
            dst.instance_token = view->instance_token;
            dst.namespace_id = view->namespace_id;
            dst.load_bias = view->load_bias;
            dst.mapping_start = view->mapping_start;
            dst.mapping_size = view->mapping_size;
            dst.raw_phdr = view->program_headers;
            dst.phnum = view->program_header_count;
            if (view->program_headers != nullptr && view->program_header_count != 0U &&
                view->program_header_count <= 64U) {
              (void)sig_guard::guarded_run([&]() noexcept {
                memcpy(dst.phdrs, view->program_headers,
                       view->program_header_count * sizeof(ElfW(Phdr)));
                dst.copied_phdrs = true;
              });
            }
            if (view->name != nullptr) {
              size_t nlen = strlen(view->name);
              if (nlen >= sizeof(dst.name)) nlen = sizeof(dst.name) - 1U;
              memcpy(dst.name, view->name, nlen);
              dst.name[nlen] = '\0';
            }
            return 0;
          },
          &sctx);

      for (size_t s = 0U; s != snap_count; ++s) {
        const ProvViewSnap& snap = snaps[s];
        yukiihook_c_image_view view{};
        view.struct_size = sizeof(view);
        view.flags = snap.flags;
        view.instance_token = snap.instance_token;
        view.namespace_id = snap.namespace_id;
        view.load_bias = snap.load_bias;
        view.mapping_start = snap.mapping_start;
        view.mapping_size = snap.mapping_size;
        view.program_headers =
            snap.copied_phdrs ? static_cast<const void*>(snap.phdrs) : snap.raw_phdr;
        view.program_header_count = snap.phnum;
        view.name = snap.name[0] != '\0' ? snap.name : nullptr;
        for (size_t i = 0U; i != count; ++i) {
          resolve_item_against_view(items[i], view, &prov);
          if (items[i].dso_phdr == static_cast<const void*>(snap.phdrs)) {
            items[i].dso_phdr = snap.raw_phdr;
          }
        }
      }
      if (heap_snaps) arena::free_bytes(snaps);
    }
  }

  // Snapshot matching loaded images under dl_iterate_phdr, then parse ELF tables / evaluate
  // IFUNCs / decompress .gnu_debugdata after releasing the dynamic linker lock.
  bool any_need_elf = false;
  for (size_t i = 0U; i != count; ++i) {
    if (items[i].resolved_addr == nullptr && !items[i].unhookable_raw_ifunc &&
        (items[i].resolve_flags & kElfTableResolveFlags) != 0U) {
      any_need_elf = true;
      break;
    }
  }
  if (any_need_elf) {
    struct SeenDlKey {
      uintptr_t bias;
      const void* phdr;
    };
    constexpr size_t kHeapBatch = 16U;
    constexpr size_t kMaxSeenKeys = 256U;
    void* heap_buf = arena::alloc_bytes(kHeapBatch * sizeof(elf_sym::detail::DlImageSnapshot));
    void* seen_buf = arena::alloc_bytes(kMaxSeenKeys * sizeof(SeenDlKey));
    elf_sym::detail::DlImageSnapshot fallback_one{};
    SeenDlKey fallback_seen[16]{};
    elf_sym::detail::DlImageSnapshot* snaps =
        heap_buf != nullptr ? static_cast<elf_sym::detail::DlImageSnapshot*>(heap_buf)
                            : &fallback_one;
    SeenDlKey* seen_keys = seen_buf != nullptr ? static_cast<SeenDlKey*>(seen_buf) : fallback_seen;
    const size_t cap = heap_buf != nullptr ? kHeapBatch : 1U;
    const size_t seen_cap = seen_buf != nullptr ? kMaxSeenKeys : 16U;
    size_t seen_count = 0U;
    size_t fallback_skip = 0U;

    for (;;) {
      struct DlBatchSnapCtx {
        PendingResolveItem* items;
        size_t item_count;
        elf_sym::detail::DlImageSnapshot* snaps;
        size_t cap;
        SeenDlKey* seen_keys;
        size_t seen_cap;
        size_t* seen_count;
        size_t fallback_skip;
        size_t raw_idx;
        size_t next_skip;
        size_t count;
        bool has_more;
      } sctx{items,       count,         snaps, cap, seen_keys, seen_cap,
             &seen_count, fallback_skip, 0U,    0U,  0U,        false};

      (void)system_phdr::iterate(
          [](struct dl_phdr_info* info, size_t, void* data) -> int {
            auto* c = static_cast<DlBatchSnapCtx*>(data);
            if (info == nullptr || info->dlpi_phdr == nullptr || info->dlpi_phnum == 0U ||
                info->dlpi_phnum > 64U) {
              return 0;
            }
            const uintptr_t bias = static_cast<uintptr_t>(info->dlpi_addr);
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
            if (x64_carrier::is_carrier_phdr_image(bias, info->dlpi_phdr, info->dlpi_phnum)) {
              return 0;
            }
#endif
            const size_t cur_idx = c->raw_idx++;
            for (size_t k = 0U; k != *(c->seen_count); ++k) {
              if (c->seen_keys[k].bias == bias && c->seen_keys[k].phdr == info->dlpi_phdr) {
                return 0;
              }
            }
            if (*(c->seen_count) >= c->seen_cap && cur_idx < c->fallback_skip) return 0;
            const char* dname = info->dlpi_name;
            char exe_buf[1024]{};
            if (dname == nullptr || dname[0] == '\0') {
              const uintptr_t probe_addr =
                  elf_sym::detail::first_load_addr(bias, info->dlpi_phdr, info->dlpi_phnum);
              if (bounds_detail::cached_main_exe_path(probe_addr, exe_buf, sizeof(exe_buf))) {
                dname = exe_buf;
              }
            }
            bool matches_any = false;
            for (size_t i = 0U; i != c->item_count; ++i) {
              const PendingResolveItem& item = c->items[i];
              if (item.resolved_addr != nullptr || item.unhookable_raw_ifunc) continue;
              if ((item.resolve_flags & kElfTableResolveFlags) == 0U) continue;
              if (elf_sym::match_dso_name(dname, item.lib_name)) {
                matches_any = true;
                break;
              }
            }
            if (!matches_any) return 0;
            if (c->count == c->cap) {
              c->has_more = true;
              c->next_skip = cur_idx;
              return 1;
            }
            if (*(c->seen_count) < c->seen_cap) {
              c->seen_keys[(*(c->seen_count))++] = {bias, info->dlpi_phdr};
            }
            elf_sym::detail::copy_dl_image_snapshot(info, dname, UINTPTR_MAX,
                                                    &c->snaps[c->count++]);
            return 0;
          },
          &sctx);

      const size_t snap_count = sctx.count <= cap ? sctx.count : cap;
      for (size_t s = 0U; s != snap_count; ++s) {
        const elf_sym::detail::DlImageSnapshot& snap = snaps[s];
        for (size_t i = 0U; i != count; ++i) {
          PendingResolveItem& item = items[i];
          if (item.resolved_addr != nullptr || item.unhookable_raw_ifunc) continue;
          if ((item.resolve_flags & kElfTableResolveFlags) == 0U) continue;
          if (!elf_sym::match_dso_name(snap.name, item.lib_name)) continue;
          item.dso_found = true;
          item.dso_load_bias = snap.load_bias;
          compute_phdr_span(snap.load_bias, snap.phdrs, snap.phnum, &item.dso_base, &item.dso_end);
          item.dso_phdr = snap.live_phdr;
          item.dso_phnum = snap.phnum;
          item.dso_image_flags = YUKIIHOOK_C_IMAGE_FLAG_FILE_BACKED | YUKIIHOOK_C_IMAGE_FLAG_SYSTEM;
          copy_bounded_image_name(item.dso_image_name, snap.name);
          const char* req_ver = item.has_sym_version ? item.sym_version : nullptr;
          elf_sym::ResolvedSymbol sym{};
          if (elf_sym::resolve_in_loaded_image(snap.load_bias, snap.phdrs, snap.phnum, snap.name,
                                               item.sym_name, req_ver, item.resolve_flags, &sym) &&
              sym.address != nullptr) {
            if (sym.is_ifunc && (item.resolve_flags & YUKIIHOOK_C_RESOLVE_EVAL_IFUNC) == 0U) {
              item.unhookable_raw_ifunc = true;
              item.resolved_addr = sym.address;
              continue;
            }
            item.resolved_addr = sym.address;
            item.sym_size = sym.symbol_size;
            item.dso_base = sym.dso_base;
            item.dso_end = sym.dso_end;
            const size_t ps = raw_sys::page_size();
            if (ps != 0U && item.dso_end <= UINTPTR_MAX - (ps - 1U)) {
              item.dso_end = (item.dso_end + ps - 1U) & ~(ps - 1U);
            }
            item.dso_phdr = snap.live_phdr;
            item.dso_phnum = snap.phnum;
            item.instance_token = 0U;
            item.namespace_id = 0U;
            const uintptr_t raw = clean_code_address(reinterpret_cast<uintptr_t>(sym.address));
            if (item.dso_base >= item.dso_end || raw < item.dso_base || raw >= item.dso_end) {
              if (!update_item_owner_by_addr(item, raw, nullptr)) {
                item.target_is_anonymous = true;
              }
            }
          }
        }
      }
      if (!sctx.has_more || snap_count == 0U) break;
      fallback_skip = sctx.next_skip;
    }
    if (seen_buf != nullptr) arena::free_bytes(seen_buf);
    if (heap_buf != nullptr) arena::free_bytes(heap_buf);
  }

  // Fallback for Bionic runtime linker (`linker64` / `linker`) omitted by older dl_iterate_phdr.
  for (size_t i = 0U; i != count; ++i) {
    PendingResolveItem& item = items[i];
    if (item.dso_found || (item.resolve_flags & kElfTableResolveFlags) == 0U) continue;
    if (elf_sym::match_dso_name("linker64", item.lib_name) ||
        elf_sym::match_dso_name("linker", item.lib_name) ||
        strstr(item.lib_name, "linker") != nullptr) {
      const char* req_ver = item.has_sym_version ? item.sym_version : nullptr;
      elf_sym::ResolvedSymbol sym{};
      if (elf_sym::resolve_symbol_global(item.lib_name, item.sym_name, req_ver, item.resolve_flags,
                                         &sym) == YUKIIHOOK_C_SUCCESS &&
          sym.address != nullptr) {
        item.dso_found = true;
        if (sym.is_ifunc && (item.resolve_flags & YUKIIHOOK_C_RESOLVE_EVAL_IFUNC) == 0U) {
          item.unhookable_raw_ifunc = true;
          item.resolved_addr = sym.address;
          continue;
        }
        item.resolved_addr = sym.address;
        item.sym_size = sym.symbol_size;
        item.dso_load_bias = sym.load_bias;
        item.dso_base = sym.dso_base;
        item.dso_end = sym.dso_end;
        copy_bounded_image_name(item.dso_image_name, sym.resolved_object);
        const size_t ps = raw_sys::page_size();
        if (ps != 0U && item.dso_end <= UINTPTR_MAX - (ps - 1U)) {
          item.dso_end = (item.dso_end + ps - 1U) & ~(ps - 1U);
        }
      }
    }
  }

  finalize_pending_batch_pins(items, count);
}

void check_active_mapped_batch(ActiveMappedCheck* items, size_t count) noexcept {
  if (items == nullptr || count == 0U) return;

  {
    image_provider_detail::ScopedProvider prov;
    if (prov.acquire()) {
      if (prov.table().iterate_images != nullptr) {
        ActiveMappedBatch pbatch{items, count};
        (void)prov.table().iterate_images(
            prov.table().context,
            [](const yukiihook_c_image_view* view, void* raw) -> int {
              if (view == nullptr || view->struct_size < sizeof(*view)) return 0;
              auto* b = static_cast<ActiveMappedBatch*>(raw);
              for (size_t i = 0U; i != b->count; ++i) {
                ActiveMappedCheck& item = b->items[i];
                if (item.still_mapped || item.instance_token == 0U) continue;
                if (view->instance_token == item.instance_token) {
                  item.still_mapped = true;
                }
              }
              return 0;
            },
            &pbatch);
      }
      if (prov.table().find_by_address != nullptr) {
        for (size_t i = 0U; i != count; ++i) {
          ActiveMappedCheck& item = items[i];
          if (item.still_mapped || item.instance_token == 0U || item.resolved_addr == nullptr) {
            continue;
          }
          const uintptr_t raw_addr =
              clean_code_address(reinterpret_cast<uintptr_t>(item.resolved_addr));
          yukiihook_c_image_view fview{};
          fview.struct_size = sizeof(fview);
          if (prov.table().find_by_address(prov.table().context, raw_addr, &fview) != 0 &&
              fview.struct_size == sizeof(fview) && fview.mapping_size != 0U &&
              fview.instance_token == item.instance_token) {
            item.still_mapped = true;
          }
        }
      }
    }
  }

  ActiveMappedBatch batch{items, count};
  (void)system_phdr::iterate(dl_check_mapped_cb, &batch);

  // For foreign anonymous stubs, verify the stub VMA itself is still mapped and executable.
  // Also fallback for Bionic's runtime linker (`linker` / `linker64`), which may be omitted from
  // `dl_iterate_phdr`.
  for (size_t i = 0U; i != count; ++i) {
    ActiveMappedCheck& item = items[i];
    if (item.resolved_addr == nullptr) continue;
    const uintptr_t raw = clean_code_address(reinterpret_cast<uintptr_t>(item.resolved_addr));
    if (item.target_is_anonymous) {
      const bool has_owner = item.instance_token != 0U || item.dso_base < item.dso_end;
      if (!has_owner || item.still_mapped) {
        bounds_detail::ParsedVma vma{};
        item.still_mapped =
            bounds_detail::query_covering_vma(raw, &vma) && (vma.prot & PROT_EXEC) != 0;
      }
      continue;
    }
    if (item.still_mapped || item.instance_token != 0U) continue;
    bounds_detail::ParsedVma vma{};
    if (bounds_detail::query_covering_vma(raw, &vma) && (vma.prot & PROT_EXEC) != 0 &&
        is_android_linker_path(vma.path)) {
      item.still_mapped = true;
    }
  }
}

namespace {

struct MonitorReentrySegment {
  static constexpr size_t kCap = 64U;
  std::atomic<uint64_t> slots[kCap]{};
  MonitorReentrySegment* next = nullptr;
};

struct MonitorReentryTable {
  static constexpr size_t kCap = 64U;
  std::atomic<uint64_t> slots[kCap]{};
  std::atomic<MonitorReentrySegment*> overflow_head{nullptr};
  arena::InternalMutex overflow_mutex{};

  [[nodiscard]] static constexpr uint64_t pack_slot(pid_t tid, uint32_t depth) noexcept {
    return (static_cast<uint64_t>(depth) << 32U) |
           static_cast<uint64_t>(static_cast<uint32_t>(tid));
  }
  [[nodiscard]] static constexpr pid_t slot_tid(uint64_t v) noexcept {
    return static_cast<pid_t>(static_cast<uint32_t>(v));
  }
  [[nodiscard]] static constexpr uint32_t slot_depth(uint64_t v) noexcept {
    return static_cast<uint32_t>(v >> 32U);
  }

  [[nodiscard]] static bool try_inc_existing(std::atomic<uint64_t>& slot, pid_t self) noexcept {
    uint64_t cur = slot.load(std::memory_order_acquire);
    while (cur != 0ULL && slot_tid(cur) == self) {
      const uint32_t d = slot_depth(cur);
      const uint64_t next = pack_slot(self, d < UINT32_MAX ? (d + 1U) : UINT32_MAX);
      if (slot.compare_exchange_weak(cur, next, std::memory_order_acq_rel,
                                     std::memory_order_acquire)) {
        return true;
      }
    }
    return false;
  }

  void enter() noexcept {
    const pid_t self = raw_sys::sys_gettid();
    const size_t base = (static_cast<size_t>(self) * 2654435761U) & (kCap - 1U);
    for (size_t step = 0U; step != kCap; ++step) {
      const size_t idx = (base + step) & (kCap - 1U);
      if (try_inc_existing(slots[idx], self)) return;
    }
    for (MonitorReentrySegment* seg = overflow_head.load(std::memory_order_acquire); seg != nullptr;
         seg = seg->next) {
      for (size_t idx = 0U; idx != MonitorReentrySegment::kCap; ++idx) {
        if (try_inc_existing(seg->slots[idx], self)) return;
      }
    }
    const uint64_t fresh = pack_slot(self, 1U);
    for (size_t step = 0U; step != kCap; ++step) {
      const size_t idx = (base + step) & (kCap - 1U);
      uint64_t expected = 0ULL;
      if (slots[idx].compare_exchange_strong(expected, fresh, std::memory_order_acq_rel,
                                             std::memory_order_acquire)) {
        return;
      }
      if (slot_tid(expected) == self && try_inc_existing(slots[idx], self)) {
        return;
      }
    }
    const pid_t pid = raw_sys::sys_getpid();
    for (size_t step = 0U; step != kCap; ++step) {
      const size_t idx = (base + step) & (kCap - 1U);
      uint64_t cur = slots[idx].load(std::memory_order_acquire);
      const pid_t occupant = slot_tid(cur);
      if (cur != 0ULL && occupant > 0 && occupant != self &&
          raw_sys::sys_tgkill(pid, occupant, 0) == -ESRCH) {
        if (slots[idx].compare_exchange_strong(cur, fresh, std::memory_order_acq_rel,
                                               std::memory_order_relaxed)) {
          return;
        }
      }
    }
    for (MonitorReentrySegment* seg = overflow_head.load(std::memory_order_acquire); seg != nullptr;
         seg = seg->next) {
      for (size_t idx = 0U; idx != MonitorReentrySegment::kCap; ++idx) {
        uint64_t expected = 0ULL;
        if (seg->slots[idx].compare_exchange_strong(expected, fresh, std::memory_order_acq_rel,
                                                    std::memory_order_acquire)) {
          return;
        }
        const pid_t occupant = slot_tid(expected);
        if (expected != 0ULL && occupant > 0 && occupant != self &&
            raw_sys::sys_tgkill(pid, occupant, 0) == -ESRCH) {
          if (seg->slots[idx].compare_exchange_strong(expected, fresh, std::memory_order_acq_rel,
                                                      std::memory_order_relaxed)) {
            return;
          }
        }
      }
    }
    arena::LockGuard<arena::InternalMutex> lk(overflow_mutex);
    for (MonitorReentrySegment* seg = overflow_head.load(std::memory_order_relaxed); seg != nullptr;
         seg = seg->next) {
      for (size_t idx = 0U; idx != MonitorReentrySegment::kCap; ++idx) {
        uint64_t expected = 0ULL;
        if (seg->slots[idx].compare_exchange_strong(expected, fresh, std::memory_order_acq_rel,
                                                    std::memory_order_acquire)) {
          return;
        }
      }
    }
    auto* next_seg = arena::alloc_obj<MonitorReentrySegment>();
    if (next_seg != nullptr) {
      next_seg->slots[0].store(fresh, std::memory_order_relaxed);
      next_seg->next = overflow_head.load(std::memory_order_relaxed);
      overflow_head.store(next_seg, std::memory_order_release);
    }
  }

  [[nodiscard]] static bool try_dec_existing(std::atomic<uint64_t>& slot, pid_t self) noexcept {
    uint64_t cur = slot.load(std::memory_order_acquire);
    while (cur != 0ULL && slot_tid(cur) == self) {
      const uint32_t d = slot_depth(cur);
      const uint64_t next = d <= 1U ? 0ULL : pack_slot(self, d - 1U);
      if (slot.compare_exchange_weak(cur, next, std::memory_order_acq_rel,
                                     std::memory_order_acquire)) {
        return true;
      }
    }
    return false;
  }

  void leave() noexcept {
    const pid_t self = raw_sys::sys_gettid();
    const size_t base = (static_cast<size_t>(self) * 2654435761U) & (kCap - 1U);
    for (size_t step = 0U; step != kCap; ++step) {
      const size_t idx = (base + step) & (kCap - 1U);
      if (try_dec_existing(slots[idx], self)) return;
    }
    for (MonitorReentrySegment* seg = overflow_head.load(std::memory_order_acquire); seg != nullptr;
         seg = seg->next) {
      for (size_t idx = 0U; idx != MonitorReentrySegment::kCap; ++idx) {
        if (try_dec_existing(seg->slots[idx], self)) return;
      }
    }
  }

  [[nodiscard]] bool active_on_current_thread() const noexcept {
    const pid_t self = raw_sys::sys_gettid();
    const size_t base = (static_cast<size_t>(self) * 2654435761U) & (kCap - 1U);
    for (size_t step = 0U; step != kCap; ++step) {
      const size_t idx = (base + step) & (kCap - 1U);
      const uint64_t cur = slots[idx].load(std::memory_order_acquire);
      if (cur != 0ULL && slot_tid(cur) == self) return true;
    }
    for (MonitorReentrySegment* seg = overflow_head.load(std::memory_order_acquire); seg != nullptr;
         seg = seg->next) {
      for (size_t idx = 0U; idx != MonitorReentrySegment::kCap; ++idx) {
        const uint64_t cur = seg->slots[idx].load(std::memory_order_acquire);
        if (cur != 0ULL && slot_tid(cur) == self) return true;
      }
    }
    return false;
  }

  void sanitize_after_fork_child(pid_t parent_tid, pid_t child_tid) noexcept {
    overflow_mutex.reset_after_fork();
    auto clean_arr = [&](std::atomic<uint64_t>* arr, size_t n) noexcept {
      for (size_t i = 0U; i != n; ++i) {
        const uint64_t cur = arr[i].load(std::memory_order_relaxed);
        if (cur == 0ULL) continue;
        if (parent_tid > 0 && slot_tid(cur) == parent_tid) {
          arr[i].store(pack_slot(child_tid, slot_depth(cur)), std::memory_order_release);
        } else {
          arr[i].store(0ULL, std::memory_order_release);
        }
      }
    };
    clean_arr(slots, kCap);
    for (MonitorReentrySegment* seg = overflow_head.load(std::memory_order_relaxed); seg != nullptr;
         seg = seg->next) {
      clean_arr(seg->slots, MonitorReentrySegment::kCap);
    }
  }

  [[nodiscard]] bool trim_idle_storage(bool can_unlink_overflow) noexcept {
    arena::LockGuard<arena::InternalMutex> lk(overflow_mutex);
    const pid_t pid = raw_sys::sys_getpid();
    auto check_arr = [&](std::atomic<uint64_t>* arr, size_t n) noexcept -> bool {
      for (size_t i = 0U; i != n; ++i) {
        const uint64_t cur = arr[i].load(std::memory_order_acquire);
        if (cur == 0ULL) continue;
        const pid_t occupant = slot_tid(cur);
        if (occupant > 0 && pid > 0 && raw_sys::sys_tgkill(pid, occupant, 0) == -ESRCH) {
          arr[i].store(0ULL, std::memory_order_release);
          continue;
        }
        return false;
      }
      return true;
    };
    if (!check_arr(slots, kCap)) return false;
    for (MonitorReentrySegment* seg = overflow_head.load(std::memory_order_acquire); seg != nullptr;
         seg = seg->next) {
      if (!check_arr(seg->slots, MonitorReentrySegment::kCap)) return false;
    }
    if (overflow_head.load(std::memory_order_acquire) != nullptr) {
      if (!can_unlink_overflow) return false;
      MonitorReentrySegment* cur = overflow_head.exchange(nullptr, std::memory_order_acq_rel);
      while (cur != nullptr) {
        MonitorReentrySegment* next = cur->next;
        arena::free_obj(cur);
        cur = next;
      }
    }
    return true;
  }
};

static_assert(std::is_trivially_destructible_v<MonitorReentryTable>,
              "MonitorReentryTable must remain trivially destructible");

MonitorReentryTable g_monitor_reentry_table{};
MonitorReentryTable g_native_operation_table{};

#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
struct NativePinCloseFrame {
  void* handle;
  bool pending;
  NativePinCloseFrame* previous;
};
struct NativePinCloseFrames {
  NativePinCloseFrame* top = nullptr;
};
zero_tls::ThreadTable<NativePinCloseFrames, 64U> g_native_pin_close_frames{};

[[nodiscard]] bool consume_native_pin_close(void* handle) noexcept {
  auto* frames = g_native_pin_close_frames.find_current();
  auto* frame = frames != nullptr ? frames->top : nullptr;
  if (frame == nullptr || !frame->pending || frame->handle != handle) return false;
  // Consume before entering the loader: a destructor's ordinary dlclose must
  // not inherit this exemption, even when it closes the same OS handle.
  frame->pending = false;
  return true;
}
#endif

#if defined(__ANDROID__) && (YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86)
struct ConstructorFrame {
  void* soinfo;
  uintptr_t image_begin = 0;
  uintptr_t image_end = 0;
  size_t native_pin_depth = 0;
  ConstructorFrame* previous = nullptr;
};
struct ConstructorFrames {
  ConstructorFrame* top = nullptr;
};
zero_tls::ThreadTable<ConstructorFrames, 64U> g_constructor_frames{};

struct ConstructorScope {
  ConstructorFrame frame;
  ConstructorFrames* stack = nullptr;
  explicit ConstructorScope(void* soinfo) noexcept : frame{soinfo} {
    stack = g_constructor_frames.get_or_create();
    if (stack != nullptr) {
      frame.previous = stack->top;
      stack->top = &frame;
    }
  }
  ~ConstructorScope() {
    if (stack != nullptr) stack->top = frame.previous;
  }
};

[[nodiscard]] bool is_native_pin_constructor(void* soinfo) noexcept {
  const auto* stack = g_constructor_frames.find_current();
  if (stack == nullptr) return false;
  for (const auto* frame = stack->top; frame != nullptr; frame = frame->previous)
    if (frame->soinfo == soinfo && frame->native_pin_depth != 0U) return true;
  return false;
}
#endif

[[maybe_unused]] [[nodiscard]] bool is_monitor_reentered() noexcept {
  return g_monitor_reentry_table.active_on_current_thread();
}

std::atomic<uint32_t> g_test_api_override{UINT32_MAX};
#if defined(__ANDROID__)
std::atomic<uint32_t> g_detected_android_api{0U};
#endif

[[nodiscard]] uint32_t detect_android_api_level() noexcept {
  const uint32_t ov = g_test_api_override.load(std::memory_order_acquire);
  if (ov != UINT32_MAX) return ov;
#if defined(__ANDROID__)
  uint32_t cached = g_detected_android_api.load(std::memory_order_acquire);
  if (cached != 0U) return cached;
  char buf[PROP_VALUE_MAX]{};
  const int len = __system_property_get("ro.build.version.sdk", buf);
  uint32_t parsed = 0U;
  if (len > 0) {
    for (int i = 0; i < len && buf[i] >= '0' && buf[i] <= '9'; ++i) {
      parsed = (parsed * 10U) + static_cast<uint32_t>(buf[i] - '0');
    }
  }
  if (parsed != 0U) {
    g_detected_android_api.store(parsed, std::memory_order_release);
  }
  return parsed;
#else
  return 0U;
#endif
}

}  // namespace

void enter_monitor_reentry() noexcept { g_monitor_reentry_table.enter(); }

void leave_monitor_reentry() noexcept { g_monitor_reentry_table.leave(); }

void enter_native_operation() noexcept { g_native_operation_table.enter(); }

void leave_native_operation() noexcept { g_native_operation_table.leave(); }

[[nodiscard]] bool native_linker_monitor_supported_by_platform() noexcept {
  const uint32_t api = detect_android_api_level();
  if (api == 0U) return true;  // Non-Android Linux glibc/musl.
  return api >= YUKIIHOOK_ANDROID_NATIVE_LINKER_MIN_API;
}

#if YUKIIHOOK_ARCH_SUPPORTED
namespace {

struct LinkerSymbols {
  std::atomic<void*> soinfo_call_constructors{nullptr};
  std::atomic<void*> soinfo_call_destructors{nullptr};
  std::atomic<void*> soinfo_get_realpath{nullptr};
  std::atomic<void*> loader_dlopen{nullptr};
  std::atomic<void*> loader_dlopen_ext{nullptr};
  std::atomic<void*> loader_dlclose{nullptr};
  std::atomic<void*> plain_dlopen{nullptr};
  std::atomic<void*> plain_dlopen_ext{nullptr};
  std::atomic<void*> plain_dlclose{nullptr};
};

LinkerSymbols g_linker_syms{};
std::atomic<uint32_t> g_linker_syms_state{0U};  // 0: uninit, 2: ready
MonitorReentryTable g_dlopen_scope_table{};
MonitorReentryTable g_dlclose_scope_table{};

struct DlopenScopeGuard {
  DlopenScopeGuard() noexcept { g_dlopen_scope_table.enter(); }
  ~DlopenScopeGuard() { g_dlopen_scope_table.leave(); }
};

struct DlcloseScopeGuard {
  DlcloseScopeGuard() noexcept { g_dlclose_scope_table.enter(); }
  ~DlcloseScopeGuard() { g_dlclose_scope_table.leave(); }
};

}  // namespace

void ensure_linker_symbols_resolved() noexcept {
  if (g_linker_syms_state.load(std::memory_order_acquire) == 2U) return;
  MonitorGuard guard;
  void* ctor_addr = nullptr;
  void* dtor_addr = nullptr;
  void* rp_addr = nullptr;
#if defined(__ANDROID__)
  const char* linker_name = sizeof(void*) == 8 ? "linker64" : "linker";
  const uint32_t lflags = YUKIIHOOK_C_RESOLVE_DYNSYM | YUKIIHOOK_C_RESOLVE_SYMTAB |
                          YUKIIHOOK_C_RESOLVE_DEBUGDATA | YUKIIHOOK_C_RESOLVE_ALLOW_CLONE_SUFFIX;
  elf_sym::ResolvedSymbol ctor_sym{};
  if (elf_sym::resolve_symbol_global(linker_name, "__dl__ZN6soinfo17call_constructorsEv", nullptr,
                                     lflags, &ctor_sym) == YUKIIHOOK_C_SUCCESS ||
      elf_sym::resolve_symbol_global(linker_name, "__dl__ZN6soinfo16CallConstructorsEv", nullptr,
                                     lflags, &ctor_sym) == YUKIIHOOK_C_SUCCESS) {
    ctor_addr = ctor_sym.address;
  }
  elf_sym::ResolvedSymbol dtor_sym{};
  if (elf_sym::resolve_symbol_global(linker_name, "__dl__ZN6soinfo16call_destructorsEv", nullptr,
                                     lflags, &dtor_sym) == YUKIIHOOK_C_SUCCESS ||
      elf_sym::resolve_symbol_global(linker_name, "__dl__ZN6soinfo15CallDestructorsEv", nullptr,
                                     lflags, &dtor_sym) == YUKIIHOOK_C_SUCCESS) {
    dtor_addr = dtor_sym.address;
  }
  elf_sym::ResolvedSymbol rp_sym{};
  if (elf_sym::resolve_symbol_global(linker_name, "__dl__ZNK6soinfo12get_realpathEv", nullptr,
                                     lflags, &rp_sym) == YUKIIHOOK_C_SUCCESS) {
    rp_addr = rp_sym.address;
  }
#endif
  void* loader_open = dlsym(RTLD_DEFAULT, "__loader_dlopen");
  void* loader_open_ext = dlsym(RTLD_DEFAULT, "__loader_android_dlopen_ext");
  void* loader_close = dlsym(RTLD_DEFAULT, "__loader_dlclose");
  void* plain_open = nullptr;
  void* plain_open_ext = nullptr;
  void* plain_close = nullptr;
  if (loader_open == nullptr) {
    plain_open = dlsym(RTLD_DEFAULT, "dlopen");
    plain_open_ext = dlsym(RTLD_DEFAULT, "android_dlopen_ext");
    plain_close = dlsym(RTLD_DEFAULT, "dlclose");
  }
  g_linker_syms.soinfo_call_constructors.store(ctor_addr, std::memory_order_release);
  g_linker_syms.soinfo_call_destructors.store(dtor_addr, std::memory_order_release);
  g_linker_syms.soinfo_get_realpath.store(rp_addr, std::memory_order_release);
  g_linker_syms.loader_dlopen.store(loader_open, std::memory_order_release);
  g_linker_syms.loader_dlopen_ext.store(loader_open_ext, std::memory_order_release);
  g_linker_syms.loader_dlclose.store(loader_close, std::memory_order_release);
  g_linker_syms.plain_dlopen.store(plain_open, std::memory_order_release);
  g_linker_syms.plain_dlopen_ext.store(plain_open_ext, std::memory_order_release);
  g_linker_syms.plain_dlclose.store(plain_close, std::memory_order_release);
  g_linker_syms_state.store(2U, std::memory_order_release);
}

namespace {

using SoinfoMethodFn = void (*)(void*);
using SoinfoGetRealpathFn = const char* (*)(const void*);
using LoaderDlopenFn = void* (*)(const char*, int, const void*);
using LoaderDlopenExtFn = void* (*)(const char*, int, const void*, const void*);
using DlopenFn = void* (*)(const char*, int);
using DlopenExtFn = void* (*)(const char*, int, const void*);
using DlcloseFn = int (*)(void*);

void on_after_dlopen() noexcept;
void on_after_dlclose() noexcept;
#if defined(__ANDROID__)
void invalidate_constructed_soinfo_cache(void* soinfo_this) noexcept;
void on_before_soinfo_constructors(void* soinfo_this) noexcept;
void on_before_soinfo_destructors(void* soinfo_this) noexcept;
#endif

void* g_orig_call_constructors = nullptr;
#if defined(__ANDROID__)
void* g_orig_call_destructors = nullptr;
#endif
void* g_orig_loader_dlopen = nullptr;
void* g_orig_loader_dlopen_ext = nullptr;
void* g_orig_dlopen = nullptr;
void* g_orig_dlopen_ext = nullptr;
void* g_orig_dlclose = nullptr;

// These pointers name generated chain relays. Clang's function sanitizer reads
// a compiler type prefix before indirect callees, which relays do not have.
template <typename Fn, typename... Args>
#if defined(__clang__)
__attribute__((noinline, no_sanitize("function")))
#else
__attribute__((noinline))
#endif
auto call_monitor_original(Fn fn, Args... args) -> decltype(fn(args...)) {
  return fn(args...);
}

__attribute__((noinline)) void hook_soinfo_call_constructors(void* soinfo_this) {
#if defined(__ANDROID__) && (YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86)
  // RTLD_NOLOAD pins issued while preparing this image must not run its
  // constructors before the outer PRE_INIT installation has completed.
  if (is_native_pin_constructor(soinfo_this)) return;
  ConstructorScope constructor_scope(soinfo_this);
#endif
  // Activate matching pending hooks AFTER relocations finish and BEFORE .init_array runs.
  if (!is_monitor_reentered()
#if defined(__ANDROID__) && (YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86)
      && constructor_scope.stack != nullptr
#endif
  ) {
#if defined(__ANDROID__)
    on_before_soinfo_constructors(soinfo_this);
#else
    on_after_dlopen();
#endif
  }
  auto orig = reinterpret_cast<SoinfoMethodFn>(
      __atomic_load_n(&g_orig_call_constructors, __ATOMIC_ACQUIRE));
  if (orig != nullptr) call_monitor_original(orig, soinfo_this);
}

#if defined(__ANDROID__)
__attribute__((noinline)) void hook_soinfo_call_destructors(void* soinfo_this) {
  invalidate_constructed_soinfo_cache(soinfo_this);
  if (g_dlclose_scope_table.active_on_current_thread() && !is_monitor_reentered()) {
    on_before_soinfo_destructors(soinfo_this);
  }
  auto orig =
      reinterpret_cast<SoinfoMethodFn>(__atomic_load_n(&g_orig_call_destructors, __ATOMIC_ACQUIRE));
  if (orig != nullptr) call_monitor_original(orig, soinfo_this);
}
#endif

template <typename Fn, typename... Args>
void* run_monitored_dlopen(void* const* orig_slot, Args... args) {
  auto orig = reinterpret_cast<Fn>(__atomic_load_n(orig_slot, __ATOMIC_ACQUIRE));
  void* handle = nullptr;
  if (orig != nullptr) {
    DlopenScopeGuard scope;
    handle = call_monitor_original(orig, args...);
  }
#if defined(__ANDROID__)
  if (!g_dlopen_scope_table.active_on_current_thread()) {
    drain_dlopen_deferred_cbs();
  }
#endif
  if (handle != nullptr && !is_monitor_reentered()) on_after_dlopen();
  return handle;
}

__attribute__((noinline)) void* hook_loader_dlopen(const char* filename, int flags,
                                                   const void* caller_addr) {
  return run_monitored_dlopen<LoaderDlopenFn>(&g_orig_loader_dlopen, filename, flags, caller_addr);
}

__attribute__((noinline)) void* hook_loader_dlopen_ext(const char* filename, int flags,
                                                       const void* extinfo,
                                                       const void* caller_addr) {
  return run_monitored_dlopen<LoaderDlopenExtFn>(&g_orig_loader_dlopen_ext, filename, flags,
                                                 extinfo, caller_addr);
}

__attribute__((noinline)) void* hook_plain_dlopen(const char* filename, int flags) {
  return run_monitored_dlopen<DlopenFn>(&g_orig_dlopen, filename, flags);
}

__attribute__((noinline)) void* hook_plain_dlopen_ext(const char* filename, int flags,
                                                      const void* extinfo) {
  return run_monitored_dlopen<DlopenExtFn>(&g_orig_dlopen_ext, filename, flags, extinfo);
}

__attribute__((noinline)) int hook_dlclose(void* handle) {
  auto orig = reinterpret_cast<DlcloseFn>(__atomic_load_n(&g_orig_dlclose, __ATOMIC_ACQUIRE));
  int rc = -1;
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  ClosingSymbol* closing = nullptr;
  const bool source_pin_close = consume_native_pin_close(handle);
  if (!source_pin_close && !is_monitor_reentered() &&
      !symbol_manager().prepare_native_dlclose(handle, &closing)) {
    symbol_manager().finish_native_dlclose(closing, false);
    return -1;
  }
#endif
  if (orig != nullptr) {
    DlcloseScopeGuard scope;
    rc = call_monitor_original(orig, handle);
  }
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  symbol_manager().finish_native_dlclose(closing, rc == 0);
#endif
#if defined(__ANDROID__)
  if (!g_dlclose_scope_table.active_on_current_thread()) {
    drain_dlclose_deferred_cbs();
  }
#endif
  if (rc == 0 && !is_monitor_reentered()) on_after_dlclose();
  return rc;
}

#if defined(__ANDROID__)
struct SoinfoMatchedImage {
  bool matched = false;
  uintptr_t load_bias = 0U;
  uintptr_t mapping_start = 0U;
  size_t mapping_size = 0U;
  const void* program_headers = nullptr;
  size_t program_header_count = 0U;
  char name[1024]{};
};

struct ConstructedSoinfoCache {
  static constexpr size_t kSlots = 256U;
  struct Entry {
    uintptr_t soinfo_ptr = 0U;
    uintptr_t words[4]{};
    size_t word_count = 0U;
    uintptr_t load_bias = 0U;
  };
  arena::InternalMutex mutex{};
  Entry slots[kSlots]{};

  [[nodiscard]] bool contains(const void* soinfo_this, const uintptr_t* sig,
                              size_t sig_count) noexcept {
    const uintptr_t p = reinterpret_cast<uintptr_t>(soinfo_this);
    if (p == 0U || sig_count == 0U) return false;
    arena::LockGuard<arena::InternalMutex> lk(mutex);
    const size_t base = ((p >> 4U) * 11400714819323198485ULL) & (kSlots - 1U);
    for (size_t step = 0U; step != 8U; ++step) {
      const Entry& e = slots[(base + step) & (kSlots - 1U)];
      if (e.soinfo_ptr == p && e.word_count == sig_count &&
          memcmp(e.words, sig, sig_count * sizeof(uintptr_t)) == 0) {
        return true;
      }
    }
    return false;
  }

  void insert(const void* soinfo_this, const uintptr_t* sig, size_t sig_count,
              uintptr_t bias) noexcept {
    const uintptr_t p = reinterpret_cast<uintptr_t>(soinfo_this);
    if (p == 0U || sig_count == 0U || sig_count > 4U) return;
    arena::LockGuard<arena::InternalMutex> lk(mutex);
    const size_t base = ((p >> 4U) * 11400714819323198485ULL) & (kSlots - 1U);
    size_t target = base;
    for (size_t step = 0U; step != 8U; ++step) {
      const size_t idx = (base + step) & (kSlots - 1U);
      if (slots[idx].soinfo_ptr == p || slots[idx].soinfo_ptr == 0U) {
        target = idx;
        break;
      }
    }
    Entry next{};
    next.soinfo_ptr = p;
    memcpy(next.words, sig, sig_count * sizeof(uintptr_t));
    next.word_count = sig_count;
    next.load_bias = bias;
    slots[target] = next;
  }

  void invalidate_soinfo(const void* soinfo_this) noexcept {
    const uintptr_t p = reinterpret_cast<uintptr_t>(soinfo_this);
    if (p == 0U) return;
    arena::LockGuard<arena::InternalMutex> lk(mutex);
    for (size_t i = 0U; i != kSlots; ++i) {
      if (slots[i].soinfo_ptr == p) slots[i] = {};
    }
  }

  void invalidate_all() noexcept {
    arena::LockGuard<arena::InternalMutex> lk(mutex);
    for (size_t i = 0U; i != kSlots; ++i) slots[i] = {};
  }
};

ConstructedSoinfoCache g_constructed_soinfo_cache{};

void invalidate_constructed_soinfo_cache(void* soinfo_this) noexcept {
  g_constructed_soinfo_cache.invalidate_soinfo(soinfo_this);
}

[[nodiscard]] bool match_soinfo_to_live_image(const void* soinfo_this,
                                              SoinfoGetRealpathFn get_realpath_fn,
                                              SoinfoMatchedImage* out) noexcept {
  if (soinfo_this == nullptr || out == nullptr) return false;
  *out = {};
  constexpr size_t kMaxWords = sizeof(void*) == 8 ? 8U : 36U;
  uintptr_t words[kMaxWords]{};
  size_t word_count = 0U;
  const uintptr_t base_ptr = reinterpret_cast<uintptr_t>(soinfo_this);
  const size_t ps = raw_sys::page_size();
  const size_t total_bytes = kMaxWords * sizeof(uintptr_t);
  if (ps != 0U && (base_ptr % ps) + total_bytes <= ps &&
      sig_guard::safe_read_bytes(base_ptr, words, total_bytes)) {
    word_count = kMaxWords;
  } else {
    const size_t first_page_bytes = ps != 0U ? (ps - (base_ptr % ps)) : 0U;
    const size_t first_words = first_page_bytes / sizeof(uintptr_t);
    if (first_words > 0U && first_words < kMaxWords &&
        sig_guard::safe_read_bytes(base_ptr, words, first_words * sizeof(uintptr_t))) {
      word_count = first_words;
      if (sig_guard::safe_read_bytes(base_ptr + first_words * sizeof(uintptr_t),
                                     &words[first_words],
                                     (kMaxWords - first_words) * sizeof(uintptr_t))) {
        word_count = kMaxWords;
      }
    } else {
      for (size_t i = 0U; i < kMaxWords; ++i) {
        if (!sig_guard::safe_read_bytes(base_ptr + i * sizeof(uintptr_t), &words[i],
                                        sizeof(uintptr_t))) {
          break;
        }
        ++word_count;
      }
    }
  }

  char realpath_buf[1024]{};
  if (get_realpath_fn != nullptr) {
    (void)sig_guard::guarded_run([&]() noexcept {
      const char* rp = get_realpath_fn(soinfo_this);
      if (rp != nullptr && rp[0] != '\0') {
        size_t rlen = strlen(rp);
        if (rlen >= sizeof(realpath_buf)) rlen = sizeof(realpath_buf) - 1U;
        memcpy(realpath_buf, rp, rlen);
        realpath_buf[rlen] = '\0';
      }
    });
  }

  struct MatchCtx {
    const uintptr_t* words;
    size_t word_count;
    const char* realpath;
    SoinfoMatchedImage* out;
    size_t best_k;
    bool best_rp_match;
    SoinfoMatchedImage fallback;
    size_t fallback_hits;
  } mctx{words, word_count, realpath_buf, out, SIZE_MAX, false, {}, 0U};

  (void)system_phdr::iterate(
      [](struct dl_phdr_info* info, size_t, void* raw) -> int {
        auto* c = static_cast<MatchCtx*>(raw);
        if (info == nullptr || info->dlpi_phdr == nullptr || info->dlpi_phnum == 0U ||
            info->dlpi_phnum > 64U) {
          return 0;
        }
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
        if (x64_carrier::is_carrier_phdr_image(static_cast<uintptr_t>(info->dlpi_addr),
                                               info->dlpi_phdr, info->dlpi_phnum)) {
          return 0;
        }
#endif
        const uintptr_t phdr_val = reinterpret_cast<uintptr_t>(info->dlpi_phdr);
        const uintptr_t phnum_val = static_cast<uintptr_t>(info->dlpi_phnum);
        size_t match_k = SIZE_MAX;
        if (c->word_count >= 2U) {
          for (size_t k = 0U; k + 1U < c->word_count; ++k) {
            if (c->words[k] == phdr_val && c->words[k + 1U] == phnum_val) {
              match_k = k;
              break;
            }
          }
        }
        uintptr_t min_addr = UINTPTR_MAX;
        uintptr_t max_addr = 0U;
        compute_phdr_span(static_cast<uintptr_t>(info->dlpi_addr), info->dlpi_phdr,
                          info->dlpi_phnum, &min_addr, &max_addr);
        if (min_addr >= max_addr) return 0;

        auto fill = [&](SoinfoMatchedImage* dst) noexcept {
          dst->matched = true;
          dst->load_bias = static_cast<uintptr_t>(info->dlpi_addr);
          dst->mapping_start = min_addr;
          dst->mapping_size = max_addr - min_addr;
          dst->program_headers = info->dlpi_phdr;
          dst->program_header_count = info->dlpi_phnum;
          const char* nm = (info->dlpi_name != nullptr && info->dlpi_name[0] != '\0')
                               ? info->dlpi_name
                               : c->realpath;
          if (nm != nullptr && nm[0] != '\0') {
            size_t nlen = strlen(nm);
            if (nlen >= sizeof(dst->name)) nlen = sizeof(dst->name) - 1U;
            memcpy(dst->name, nm, nlen);
            dst->name[nlen] = '\0';
          }
        };

        const bool rp_match = c->realpath[0] != '\0' && info->dlpi_name != nullptr &&
                              strcmp(info->dlpi_name, c->realpath) == 0;
        if (match_k != SIZE_MAX) {
          if (match_k < c->best_k || (match_k == c->best_k && rp_match && !c->best_rp_match)) {
            c->best_k = match_k;
            c->best_rp_match = rp_match;
            fill(c->out);
            if (match_k == 0U && (c->realpath[0] == '\0' || rp_match)) return 1;
          }
          return 0;
        }
        if (rp_match) {
          if (c->fallback_hits == 0U) fill(&c->fallback);
          ++c->fallback_hits;
        }
        return 0;
      },
      &mctx);

  if (out->matched) return true;
  if (mctx.fallback_hits == 1U) {
    *out = mctx.fallback;
    return true;
  }
  return false;
}
#endif

void on_after_dlopen() noexcept {
  ForkOpGuard fork_guard(true);
  if (!fork_guard.ok()) return;
  symbol_manager().process_dlopen();
}

void on_after_dlclose() noexcept {
  ForkOpGuard fork_guard(true);
  if (!fork_guard.ok()) return;
  symbol_manager().process_dlclose();
}

#if defined(__ANDROID__)
void on_before_soinfo_constructors(void* soinfo_this) noexcept {
  ForkOpGuard fork_guard(true);
  if (!fork_guard.ok()) return;
  symbol_manager().process_system_pre_init(soinfo_this);
}

void on_before_soinfo_destructors(void* soinfo_this) noexcept {
  ForkOpGuard fork_guard(true);
  if (!fork_guard.ok()) return;
  symbol_manager().process_system_pre_unmap(soinfo_this);
}
#endif

}  // namespace
#endif  // YUKIIHOOK_ARCH_SUPPORTED

void linker_monitor_sanitize_after_fork_child(pid_t parent_tid, pid_t child_tid) noexcept {
  g_monitor_reentry_table.sanitize_after_fork_child(parent_tid, child_tid);
  g_native_operation_table.sanitize_after_fork_child(parent_tid, child_tid);
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  (void)g_native_pin_close_frames.rebind_after_fork_child(
      parent_tid, [](NativePinCloseFrames&) noexcept { return false; });
#endif
#if defined(__ANDROID__) && (YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86)
  (void)g_constructor_frames.rebind_after_fork_child(
      parent_tid, [](ConstructorFrames&) noexcept { return false; });
#endif
#if YUKIIHOOK_ARCH_SUPPORTED
  g_dlopen_scope_table.sanitize_after_fork_child(parent_tid, child_tid);
  g_dlclose_scope_table.sanitize_after_fork_child(parent_tid, child_tid);
#if defined(__ANDROID__)
  if (g_constructed_soinfo_cache.mutex.is_locked()) {
    raw_sys::raw_zero_bytes(g_constructed_soinfo_cache.slots,
                            sizeof(g_constructed_soinfo_cache.slots));
  }
  g_constructed_soinfo_cache.mutex.reset_after_fork();
#endif
#endif
}

bool linker_monitor_trim_idle_tables(bool single_threaded) noexcept {
  const bool ok0 = g_monitor_reentry_table.trim_idle_storage(single_threaded);
  const bool native_ok = g_native_operation_table.trim_idle_storage(single_threaded);
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  if (!g_native_pin_close_frames.trim_idle_storage_if(
          single_threaded,
          [](const NativePinCloseFrames& frames) noexcept { return frames.top == nullptr; }))
    return false;
#endif
#if defined(__ANDROID__) && (YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86)
  if (!g_constructor_frames.trim_idle_storage_if(
          single_threaded,
          [](const ConstructorFrames& frames) noexcept { return frames.top == nullptr; }))
    return false;
#endif
#if YUKIIHOOK_ARCH_SUPPORTED
  const bool ok1 = g_dlopen_scope_table.trim_idle_storage(single_threaded);
  const bool ok2 = g_dlclose_scope_table.trim_idle_storage(single_threaded);
  return ok0 && native_ok && ok1 && ok2;
#else
  return ok0 && native_ok;
#endif
}

[[nodiscard]] int32_t SymbolHookManager::register_observer(
    yukiihook_c_image_event_fn callback, void* user_data,
    yukiihook_c_image_observer** out_handle) noexcept {
  if (out_handle != nullptr) *out_handle = nullptr;
  if (callback == nullptr || out_handle == nullptr) return YUKIIHOOK_C_NULL_POINTER;

  const bool have_provider = image_provider_detail::has_provider();
  const bool native_supported = native_linker_monitor_supported_by_platform();
  if (!native_supported && !have_provider) {
    arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
    if (!monitor_initialized_) monitor_mode_ = YUKIIHOOK_C_LINKER_MONITOR_UNSUPPORTED_API;
    return YUKIIHOOK_C_UNSUPPORTED_PLATFORM;
  }

  auto* obs = arena::alloc_obj<yukiihook_c_image_observer>();
  if (obs == nullptr) return YUKIIHOOK_C_OUT_OF_MEMORY;
  obs->callback = callback;
  obs->user_data = user_data;

#if YUKIIHOOK_ARCH_SUPPORTED
  if (native_supported) {
    ensure_linker_symbols_resolved();
  }
#endif

  // Snapshot baseline system images outside locks to preserve linker lock hierarchy.
  const SystemImageSnapshot baseline =
      native_supported ? snapshot_live_system_images() : SystemImageSnapshot{};
  SeenSystemImage* baseline_head = baseline.head;

  {
    image_provider_detail::AmbientOpScope prov_op_scope;
    arena::LockGuard<arena::InternalMutex> op_lock(op_mutex_);
    MonitorGuard guard;
    if (native_supported) {
      if (monitor_operation_) {
        free_seen_system_images(baseline_head);
        arena::free_obj(obs);
        return YUKIIHOOK_C_CONCURRENT_UNSAFE;
      }
      ensure_monitor_locked();
    } else {
      arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
      if (!monitor_initialized_) monitor_mode_ = YUKIIHOOK_C_LINKER_MONITOR_PROVIDER_ONLY;
    }
    arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
    obs->id = ++next_observer_id_;
    const bool was_empty = observers_ == nullptr;
    obs->next = observers_;
    observers_ = obs;
    if (was_empty) {
      seen_sys_images_ = baseline_head;
      seen_dlpi_adds_ = baseline.adds;
      seen_dlpi_subs_ = baseline.subs;
      seen_have_dlpi_gen_ = baseline.have_gen;
      ++sys_image_mutation_seq_;
      baseline_head = nullptr;
    }
  }

  free_seen_system_images(baseline_head);
  *out_handle = obs;
  return YUKIIHOOK_C_SUCCESS;
}

[[nodiscard]] int32_t SymbolHookManager::unregister_observer(
    yukiihook_c_image_observer* handle) noexcept {
  if (handle == nullptr) return YUKIIHOOK_C_NULL_POINTER;
  SeenSystemImage* to_free = nullptr;
  bool found = false;
  {
    image_provider_detail::AmbientOpScope prov_op_scope;
    arena::LockGuard<arena::InternalMutex> op_lock(op_mutex_);
    arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
    yukiihook_c_image_observer* prev = nullptr;
    yukiihook_c_image_observer* cur = observers_;
    while (cur != nullptr && cur != handle) {
      prev = cur;
      cur = cur->next;
    }
    if (cur != nullptr) {
      found = true;
      {
        arena::LockGuard<arena::InternalMutex> cb_lock(cur->cb_mutex);
        cur->active.store(false, std::memory_order_release);
      }
      if (prev == nullptr)
        observers_ = cur->next;
      else
        prev->next = cur->next;
      cur->next = nullptr;
      if (observers_ == nullptr) {
        to_free = seen_sys_images_;
        seen_sys_images_ = nullptr;
        seen_dlpi_adds_ = 0U;
        seen_dlpi_subs_ = 0U;
        seen_have_dlpi_gen_ = false;
        ++sys_image_mutation_seq_;
      }
    }
  }
  free_seen_system_images(to_free);
  if (!found) return YUKIIHOOK_C_NOT_FOUND;

  const pid_t self_tid = raw_sys::sys_gettid();
  const pid_t pid = raw_sys::sys_getpid();
  unsigned spin = 0U;
  for (;;) {
    bool other_in_flight = false;
    {
      arena::LockGuard<arena::InternalMutex> cb_lock(handle->cb_mutex);
      for (const ActiveObserverCall* c = handle->active_calls; c != nullptr; c = c->next) {
        if (c->tid != self_tid) {
          if ((spin & 63U) == 63U && raw_sys::sys_tgkill(pid, c->tid, 0) == -ESRCH) {
            continue;
          }
          other_in_flight = true;
          break;
        }
      }
    }
    if (!other_in_flight) break;
    ++spin;
    raw_sys::sys_sched_yield();
  }

  release_image_observer(handle);
  return YUKIIHOOK_C_SUCCESS;
}

[[nodiscard]] int32_t SymbolHookManager::notify_image_event(
    uint32_t event, const yukiihook_c_image_view* view) noexcept {
  if (view == nullptr) return YUKIIHOOK_C_NULL_POINTER;
  if (view->struct_size != sizeof(yukiihook_c_image_view)) return YUKIIHOOK_C_INVALID_ARGUMENT;
  if (event == YUKIIHOOK_C_IMAGE_EVENT_PRE_INIT) return notify_image_pre_init(*view);
  if (event == YUKIIHOOK_C_IMAGE_EVENT_PRE_UNMAP) return notify_image_pre_unmap(*view);
  if (event == YUKIIHOOK_C_IMAGE_EVENT_UNMAPPED) return notify_image_unmapped(*view);
  return YUKIIHOOK_C_INVALID_ARGUMENT;
}

static void sort_pending_items_by_id(PendingResolveItem* items, size_t count) noexcept {
  for (size_t i = 1U; i < count; ++i) {
    for (size_t j = i; j > 0U && items[j - 1U].id > items[j].id; --j) {
      std::swap(items[j - 1U], items[j]);
    }
  }
}

[[nodiscard]] __attribute__((noinline)) int32_t
SymbolHookManager::notify_image_pre_init(const yukiihook_c_image_view& view) noexcept {
  if (view.name != nullptr && view.name[0] != '\0') {
    uint64_t after_id = 0U;
    for (;;) {
      PendingResolveItem items[kChunkSize]{};
      size_t count = 0U;
      {
        arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
        for (yukiihook_c_symbol_hook* e = entries_; e != nullptr; e = e->next) {
          if (e->state != YUKIIHOOK_C_SYM_STATE_PENDING || e->installing ||
              e->suppress_rehook_count != 0U || e->id <= after_id) {
            continue;
          }
          if (!elf_sym::match_dso_name(view.name, e->lib_name)) continue;
          if (count == kChunkSize) {
            size_t max_idx = 0U;
            for (size_t k = 1U; k != kChunkSize; ++k) {
              if (items[k].id > items[max_idx].id) max_idx = k;
            }
            if (e->id >= items[max_idx].id) continue;
            fill_pending_item_from_entry(items[max_idx], *e);
          } else {
            fill_pending_item_from_entry(items[count], *e);
            ++count;
          }
        }
      }
      if (count == 0U) break;
      sort_pending_items_by_id(items, count);
      uint64_t max_seen = after_id;
      {
        image_provider_detail::ScopedProvider prov_guard;
        const yukiihook_c_image_provider* prov_ptr =
            prov_guard.acquire() ? &prov_guard.table() : nullptr;
        for (size_t i = 0U; i != count; ++i) {
          if (items[i].id > max_seen) max_seen = items[i].id;
          resolve_item_against_view(items[i], view, prov_ptr);
          if (items[i].resolved_addr != nullptr && !items[i].unhookable_raw_ifunc &&
              items[i].instance_token == 0U) {
            const uintptr_t raw =
                clean_code_address(reinterpret_cast<uintptr_t>(items[i].resolved_addr));
            snapshot_vma_identity(raw, &items[i].have_vma_id, &items[i].vma_inode,
                                  &items[i].vma_dev_major, &items[i].vma_dev_minor,
                                  &items[i].vma_file_offset);
            items[i].have_phdr_hash =
                compute_phdr_table_hash(items[i].dso_phdr, items[i].dso_phnum, &items[i].phdr_hash);
          }
        }
      }
      after_id = max_seen;

      CallbackDispatch cbs[kChunkSize]{};
      size_t cb_count = 0U;
      EffDsoResolveReq eff_reqs[kChunkSize]{};
      size_t eff_req_count = 0U;
      {
        image_provider_detail::AmbientOpScope prov_op_scope(&view);
        arena::LockGuard<arena::InternalMutex> op_lock(op_mutex_);
        MonitorGuard guard;
        ScopedSuspendTransaction suspend_tx;
        for (size_t i = 0U; i != count; ++i) {
          if (!items[i].dso_found) continue;
          yukiihook_c_symbol_hook* e = find_by_id_locked(items[i].id);
          if (e == nullptr || e->state != YUKIIHOOK_C_SYM_STATE_PENDING || e->installing) continue;
          CallbackDispatch cb{};
          EffDsoResolveReq req{};
          (void)activate_resolved_entry_locked(e, items[i], nullptr, &cb, 0U, &req, true);
          if (req.entry_id != 0U && eff_req_count < kChunkSize) eff_reqs[eff_req_count++] = req;
          if (cb.callback != nullptr && cb_count < kChunkSize) cbs[cb_count++] = cb;
        }
      }
      if (eff_req_count != 0U) resolve_effective_dso_unlocked(eff_reqs, eff_req_count);
      for (size_t i = 0U; i != cb_count; ++i) invoke_and_release_callback(cbs[i]);
      if (count < kChunkSize) break;
    }
  }
  (void)broadcast_image_event(YUKIIHOOK_C_IMAGE_EVENT_PRE_INIT, view);
  return YUKIIHOOK_C_SUCCESS;
}

[[nodiscard]] __attribute__((noinline)) bool SymbolHookManager::teardown_pre_unmap_entries(
    const yukiihook_c_image_view& view) noexcept {
  for (;;) {
    CallbackDispatch cbs[kChunkSize]{};
    size_t cb_count = 0U;
    bool more = false;
    bool busy_abort = false;
    {
      image_provider_detail::AmbientOpScope prov_op_scope(&view);
      arena::LockGuard<arena::InternalMutex> op_lock(op_mutex_);
      MonitorGuard guard;
      for (yukiihook_c_symbol_hook* e = entries_; e != nullptr; e = e->next) {
        bool installing_match = false;
        bool busy_or_tx = false;
        {
          arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
          installing_match = installing_entry_matches_view_locked(*e, view);
          busy_or_tx = e->installing || e->uninstalling || entry_owned_by_tx_locked(*e);
        }
        if (installing_match) {
          busy_abort = true;
          break;
        }
        if (e->state != YUKIIHOOK_C_SYM_STATE_INSTALLED) continue;
        if (!entry_matches_view(*e, view)) continue;
        if (busy_or_tx) {
          busy_abort = true;
          break;
        }
        if (cb_count == kChunkSize) {
          more = true;
          break;
        }
        const int32_t rc =
            teardown_installed_entry_locked(e, true, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES);
        if (rc == YUKIIHOOK_C_CONCURRENT_UNSAFE || rc == YUKIIHOOK_C_PATCH_REJECTED) {
          busy_abort = true;
          break;
        }
        void* old_addr = e->resolved_addr;
        const bool fire_unloaded = reset_entry_on_unload(e);
        if (fire_unloaded && e->callback != nullptr) {
          retain_symbol_hook(e);
          cbs[cb_count++] = {e, e->callback, e->user_data, YUKIIHOOK_C_SYM_EVENT_UNLOADED,
                             0, old_addr,    nullptr};
        }
      }
    }
    for (size_t i = 0U; i != cb_count; ++i) invoke_and_release_callback(cbs[i]);
    if (busy_abort) return false;
    if (!more) break;
  }
  return true;
}

[[nodiscard]] __attribute__((noinline)) int32_t
SymbolHookManager::notify_image_pre_unmap(const yukiihook_c_image_view& view) noexcept {
  if (has_active_calls_in_image(view.instance_token, view.mapping_start, view.mapping_size)) {
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  }
  if (drain_and_check_intel_retired_in_image(view.instance_token, view.mapping_start,
                                             view.mapping_size)) {
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  }
  // Phase 1 dry-run: verify all installed SymbolHooks and registered observers can cleanly
  // detach BEFORE mutating any GOT slot or `.text` hook.
  {
    image_provider_detail::AmbientOpScope prov_op_scope(&view);
    arena::LockGuard<arena::InternalMutex> op_lock(op_mutex_);
    MonitorGuard guard;
    for (yukiihook_c_symbol_hook* e = entries_; e != nullptr; e = e->next) {
      bool installing_match = false;
      bool busy_or_tx = false;
      {
        arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
        installing_match = installing_entry_matches_view_locked(*e, view);
        busy_or_tx = e->installing || e->uninstalling || entry_owned_by_tx_locked(*e);
      }
      if (installing_match) {
        return YUKIIHOOK_C_CONCURRENT_UNSAFE;
      }
      if (e->state != YUKIIHOOK_C_SYM_STATE_INSTALLED) continue;
      if (!entry_matches_view(*e, view)) continue;
      if (busy_or_tx || !can_teardown_entry_now_locked(*e)) {
        return YUKIIHOOK_C_CONCURRENT_UNSAFE;
      }
    }
  }
  if (broadcast_image_event(YUKIIHOOK_C_IMAGE_EVENT_PRE_UNMAP_CHECK, view) != YUKIIHOOK_C_SUCCESS) {
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  }
  if (broadcast_image_event(YUKIIHOOK_C_IMAGE_EVENT_PRE_UNMAP, view) != YUKIIHOOK_C_SUCCESS) {
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  }
  if (!teardown_pre_unmap_entries(view)) {
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  }
  if (drain_and_check_intel_retired_in_image(view.instance_token, view.mapping_start,
                                             view.mapping_size)) {
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  }
  invalidate_elf_gaps_in_range(view.mapping_start, view.mapping_size, view.instance_token);
#if defined(__arm__)
  arm32_deflector::invalidate_range(view.mapping_start, view.mapping_size, view.instance_token);
#endif
  return YUKIIHOOK_C_SUCCESS;
}

[[nodiscard]] __attribute__((noinline)) int32_t
SymbolHookManager::notify_image_unmapped(const yukiihook_c_image_view& view) noexcept {
  invalidate_elf_gaps_in_range(view.mapping_start, view.mapping_size, view.instance_token);
#if defined(__arm__)
  arm32_deflector::invalidate_range(view.mapping_start, view.mapping_size, view.instance_token);
#endif
  purge_unmapped_orphans_in_range(view.mapping_start, view.mapping_size, view.instance_token);
  for (;;) {
    CallbackDispatch cbs[kChunkSize]{};
    size_t cb_count = 0U;
    bool more = false;
    {
      image_provider_detail::AmbientOpScope prov_op_scope(&view);
      arena::LockGuard<arena::InternalMutex> op_lock(op_mutex_);
      MonitorGuard guard;
      for (yukiihook_c_symbol_hook* e = entries_; e != nullptr; e = e->next) {
        if (e->state != YUKIIHOOK_C_SYM_STATE_INSTALLED || e->uninstalling) continue;
        if (!entry_matches_view(*e, view)) continue;
        if (cb_count == kChunkSize) {
          more = true;
          break;
        }
        void* old_addr = e->resolved_addr;
        if (teardown_installed_entry_locked(e, false, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES) ==
            YUKIIHOOK_C_CONCURRENT_UNSAFE)
          continue;
        const bool fire_unloaded = reset_entry_on_unload(e);
        if (fire_unloaded && e->callback != nullptr) {
          retain_symbol_hook(e);
          cbs[cb_count++] = {e, e->callback, e->user_data, YUKIIHOOK_C_SYM_EVENT_UNLOADED,
                             0, old_addr,    nullptr};
        }
      }
    }
    for (size_t i = 0U; i != cb_count; ++i) invoke_and_release_callback(cbs[i]);
    if (!more) break;
  }
  (void)broadcast_image_event(YUKIIHOOK_C_IMAGE_EVENT_UNMAPPED, view);
  return YUKIIHOOK_C_SUCCESS;
}

void SymbolHookManager::process_dlopen(bool allow_provider,
                                       bool defer_callbacks_in_dlopen) noexcept {
  uint64_t after_id = 0U;
  for (;;) {
    PendingResolveItem items[kChunkSize]{};
    size_t count = 0U;

    {
      arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
      for (yukiihook_c_symbol_hook* e = entries_; e != nullptr; e = e->next) {
        if (e->state != YUKIIHOOK_C_SYM_STATE_PENDING || e->installing ||
            e->suppress_rehook_count != 0U || e->id <= after_id) {
          continue;
        }
        if (!allow_provider && (e->resolve_flags & kElfTableResolveFlags) == 0U) continue;
        if (count == kChunkSize) {
          size_t max_idx = 0U;
          for (size_t k = 1U; k != kChunkSize; ++k) {
            if (items[k].id > items[max_idx].id) max_idx = k;
          }
          if (e->id >= items[max_idx].id) continue;
          fill_pending_item_from_entry(items[max_idx], *e);
        } else {
          fill_pending_item_from_entry(items[count], *e);
          ++count;
        }
      }
    }

    if (count == 0U) break;
    sort_pending_items_by_id(items, count);
    uint64_t max_seen = after_id;
    for (size_t i = 0U; i != count; ++i) {
      if (items[i].id > max_seen) max_seen = items[i].id;
    }
    after_id = max_seen;

    if (defer_callbacks_in_dlopen) {
      MonitorGuard resolve_guard;
      resolve_pending_batch(items, count, allow_provider);
    } else {
      resolve_pending_batch(items, count, allow_provider);
    }

    CallbackDispatch cbs[kChunkSize]{};
    size_t cb_count = 0U;
    EffDsoResolveReq eff_reqs[kChunkSize]{};
    size_t eff_req_count = 0U;
    {
      image_provider_detail::AmbientOpScope prov_op_scope;
      arena::LockGuard<arena::InternalMutex> op_lock(op_mutex_);
      MonitorGuard guard;
      ScopedSuspendTransaction suspend_tx;
      for (size_t i = 0U; i != count; ++i) {
        if (!items[i].dso_found) continue;
        yukiihook_c_symbol_hook* e = find_by_id_locked(items[i].id);
        if (e == nullptr || e->state != YUKIIHOOK_C_SYM_STATE_PENDING || e->installing) continue;
        CallbackDispatch cb{};
        EffDsoResolveReq req{};
        (void)activate_resolved_entry_locked(e, items[i], nullptr, &cb, 0U, &req,
                                             defer_callbacks_in_dlopen);
        if (req.entry_id != 0U && eff_req_count < kChunkSize) eff_reqs[eff_req_count++] = req;
        if (cb.callback != nullptr && cb_count < kChunkSize) cbs[cb_count++] = cb;
      }
    }
    release_pending_batch_leases(items, count);
    if (eff_req_count != 0U) {
      resolve_effective_dso_unlocked(eff_reqs, eff_req_count, allow_provider);
    }
    for (size_t i = 0U; i != cb_count; ++i) {
#if defined(__ANDROID__) && YUKIIHOOK_ARCH_SUPPORTED
      if (defer_callbacks_in_dlopen && g_dlopen_scope_table.active_on_current_thread()) {
        enqueue_dlopen_deferred_cb(cbs[i]);
        continue;
      }
#endif
      invoke_and_release_callback(cbs[i]);
    }

    if (count < kChunkSize) break;
  }
#if defined(__ANDROID__) && YUKIIHOOK_ARCH_SUPPORTED
  if (defer_callbacks_in_dlopen && g_dlopen_scope_table.active_on_current_thread()) {
    return;
  }
#endif
  sync_system_images_for_observers();
}

#if defined(__ANDROID__) && YUKIIHOOK_ARCH_SUPPORTED
void SymbolHookManager::process_system_pre_init(void* soinfo_this) noexcept {
  // On 32-bit Android, soinfo begins with old_name_[128] before phdr/phnum; skip it so the
  // signature hashes phdr/phnum/base rather than the leading name bytes.
  const uintptr_t sig_addr =
      reinterpret_cast<uintptr_t>(soinfo_this) + (sizeof(void*) == 8U ? 0U : 128U);
  uintptr_t sig_words[4]{};
  size_t sig_count = 0U;
  SoinfoMatchedImage matched{};
  {
    MonitorGuard probe_guard;
    if (sig_guard::safe_read_bytes(sig_addr, sig_words, sizeof(sig_words))) {
      sig_count = 4U;
    } else if (sig_guard::safe_read_bytes(sig_addr, sig_words, 2U * sizeof(uintptr_t))) {
      sig_count = 2U;
    }
    if (sig_count != 0U && g_constructed_soinfo_cache.contains(soinfo_this, sig_words, sig_count)) {
      return;
    }

    bool any_work = false;
    {
      arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
      if (observers_ != nullptr) {
        any_work = true;
      } else {
        for (yukiihook_c_symbol_hook* e = entries_; e != nullptr; e = e->next) {
          if (e->state == YUKIIHOOK_C_SYM_STATE_PENDING && e->suppress_rehook_count == 0U &&
              (e->resolve_flags & kElfTableResolveFlags) != 0U) {
            any_work = true;
            break;
          }
        }
      }
    }
    if (!any_work) {
      if (sig_count != 0U) {
        g_constructed_soinfo_cache.insert(soinfo_this, sig_words, sig_count, 0U);
      }
      return;
    }

    const auto get_rp = reinterpret_cast<SoinfoGetRealpathFn>(
        g_linker_syms.soinfo_get_realpath.load(std::memory_order_acquire));
    if (!match_soinfo_to_live_image(soinfo_this, get_rp, &matched)) {
      // Released probe_guard happens at end of scope; handle fallback outside MonitorGuard.
    } else if (sig_count != 0U) {
      g_constructed_soinfo_cache.insert(soinfo_this, sig_words, sig_count, matched.load_bias);
    }
  }
  if (!matched.matched) {
#if !(YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86)
    process_dlopen(/*allow_provider=*/false, /*defer_callbacks_in_dlopen=*/true);
#endif
    return;
  }
#if defined(__ANDROID__) && (YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86)
  if (auto* frames = g_constructor_frames.find_current();
      frames != nullptr && frames->top != nullptr && frames->top->soinfo == soinfo_this &&
      matched.mapping_size <= UINTPTR_MAX - matched.mapping_start) {
    frames->top->image_begin = matched.mapping_start;
    frames->top->image_end = matched.mapping_start + matched.mapping_size;
  }
#endif

  yukiihook_c_image_view view{};
  view.struct_size = sizeof(view);
  view.flags = YUKIIHOOK_C_IMAGE_FLAG_FILE_BACKED | YUKIIHOOK_C_IMAGE_FLAG_SYSTEM;
  view.instance_token = 0U;
  view.namespace_id = 0U;
  view.load_bias = matched.load_bias;
  view.mapping_start = matched.mapping_start;
  view.mapping_size = matched.mapping_size;
  view.program_headers = matched.program_headers;
  view.program_header_count = matched.program_header_count;
  view.name = matched.name;

  if (view.name != nullptr && view.name[0] != '\0') {
    uint64_t after_id = 0U;
    for (;;) {
      PendingResolveItem items[kChunkSize]{};
      size_t count = 0U;
      {
        arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
        for (yukiihook_c_symbol_hook* e = entries_; e != nullptr; e = e->next) {
          if (e->state != YUKIIHOOK_C_SYM_STATE_PENDING || e->installing ||
              e->suppress_rehook_count != 0U || e->id <= after_id) {
            continue;
          }
          if ((e->resolve_flags & kElfTableResolveFlags) == 0U) continue;
          if (!elf_sym::match_dso_name(view.name, e->lib_name)) continue;
          if (count == kChunkSize) {
            size_t max_idx = 0U;
            for (size_t k = 1U; k != kChunkSize; ++k) {
              if (items[k].id > items[max_idx].id) max_idx = k;
            }
            if (e->id >= items[max_idx].id) continue;
            fill_pending_item_from_entry(items[max_idx], *e);
          } else {
            fill_pending_item_from_entry(items[count], *e);
            ++count;
          }
        }
      }
      if (count == 0U) break;
      sort_pending_items_by_id(items, count);
      uint64_t max_seen = after_id;
      {
        MonitorGuard resolve_guard;
        for (size_t i = 0U; i != count; ++i) {
          if (items[i].id > max_seen) max_seen = items[i].id;
          resolve_item_against_view(items[i], view, nullptr);
          if (items[i].resolved_addr != nullptr && !items[i].unhookable_raw_ifunc &&
              items[i].instance_token == 0U) {
            const uintptr_t raw =
                clean_code_address(reinterpret_cast<uintptr_t>(items[i].resolved_addr));
            snapshot_vma_identity(raw, &items[i].have_vma_id, &items[i].vma_inode,
                                  &items[i].vma_dev_major, &items[i].vma_dev_minor,
                                  &items[i].vma_file_offset);
            items[i].have_phdr_hash =
                compute_phdr_table_hash(items[i].dso_phdr, items[i].dso_phnum, &items[i].phdr_hash);
          }
        }
      }
      after_id = max_seen;

      CallbackDispatch cbs[kChunkSize]{};
      size_t cb_count = 0U;
      EffDsoResolveReq eff_reqs[kChunkSize]{};
      size_t eff_req_count = 0U;
      {
        image_provider_detail::AmbientOpScope prov_op_scope;
        arena::LockGuard<arena::InternalMutex> op_lock(op_mutex_);
        MonitorGuard guard;
        ScopedSuspendTransaction suspend_tx;
        for (size_t i = 0U; i != count; ++i) {
          if (!items[i].dso_found) continue;
          yukiihook_c_symbol_hook* e = find_by_id_locked(items[i].id);
          if (e == nullptr || e->state != YUKIIHOOK_C_SYM_STATE_PENDING || e->installing) continue;
          CallbackDispatch cb{};
          EffDsoResolveReq req{};
          (void)activate_resolved_entry_locked(e, items[i], nullptr, &cb, 0U, &req, true);
          if (req.entry_id != 0U && eff_req_count < kChunkSize) eff_reqs[eff_req_count++] = req;
          if (cb.callback != nullptr && cb_count < kChunkSize) cbs[cb_count++] = cb;
        }
      }
      if (eff_req_count != 0U) {
        resolve_effective_dso_unlocked(eff_reqs, eff_req_count, /*allow_provider=*/true,
                                       /*allow_dl_iterate=*/true);
      }
      for (size_t i = 0U; i != cb_count; ++i) {
        if (g_dlopen_scope_table.active_on_current_thread()) {
          enqueue_dlopen_deferred_cb(cbs[i]);
        } else {
          invoke_and_release_callback(cbs[i]);
        }
      }
      if (count < kChunkSize) break;
    }
  }

  bool should_broadcast_pre_init = false;
  {
    arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
    if (observers_ != nullptr) {
      bool already_seen = false;
      for (SeenSystemImage* s = seen_sys_images_; s != nullptr; s = s->next) {
        if (s->load_bias == matched.load_bias && s->mapping_start == matched.mapping_start &&
            s->mapping_size == matched.mapping_size &&
            s->program_headers == matched.program_headers &&
            s->program_header_count == matched.program_header_count &&
            strcmp(s->name, matched.name) == 0) {
          already_seen = true;
          break;
        }
      }
      if (!already_seen) {
        auto* node = arena::alloc_obj<SeenSystemImage>();
        if (node != nullptr) {
          node->load_bias = matched.load_bias;
          node->mapping_start = matched.mapping_start;
          node->mapping_size = matched.mapping_size;
          node->program_headers = matched.program_headers;
          node->program_header_count = matched.program_header_count;
          memcpy(node->name, matched.name, sizeof(node->name));
          node->still_present = true;
          node->next = seen_sys_images_;
          seen_sys_images_ = node;
          ++sys_image_mutation_seq_;
        }
        should_broadcast_pre_init = true;
      }
    }
  }
  if (should_broadcast_pre_init) {
    MonitorGuard observer_guard;
    (void)broadcast_image_event(YUKIIHOOK_C_IMAGE_EVENT_PRE_INIT, view);
  }
}

void SymbolHookManager::process_system_pre_unmap(void* soinfo_this) noexcept {
  SoinfoMatchedImage matched{};
  {
    MonitorGuard probe_guard;
    g_constructed_soinfo_cache.invalidate_soinfo(soinfo_this);
    const auto get_rp = reinterpret_cast<SoinfoGetRealpathFn>(
        g_linker_syms.soinfo_get_realpath.load(std::memory_order_acquire));
    if (!match_soinfo_to_live_image(soinfo_this, get_rp, &matched)) return;
  }

  yukiihook_c_image_view view{};
  view.struct_size = sizeof(view);
  view.flags = YUKIIHOOK_C_IMAGE_FLAG_FILE_BACKED | YUKIIHOOK_C_IMAGE_FLAG_SYSTEM;
  view.instance_token = 0U;
  view.namespace_id = 0U;
  view.load_bias = matched.load_bias;
  view.mapping_start = matched.mapping_start;
  view.mapping_size = matched.mapping_size;
  view.program_headers = matched.program_headers;
  view.program_header_count = matched.program_header_count;
  view.name = matched.name;

  {
    MonitorGuard observer_guard;
    (void)broadcast_image_event(YUKIIHOOK_C_IMAGE_EVENT_PRE_UNMAP, view);
  }

  uint64_t before_id = UINT64_MAX;
  for (;;) {
    CallbackDispatch cbs[kChunkSize]{};
    size_t cb_count = 0U;
    bool progressed = false;
    {
      image_provider_detail::AmbientOpScope prov_op_scope;
      arena::LockGuard<arena::InternalMutex> op_lock(op_mutex_);
      MonitorGuard guard;
      for (yukiihook_c_symbol_hook* e = entries_; e != nullptr; e = e->next) {
        if (e->state != YUKIIHOOK_C_SYM_STATE_INSTALLED || e->instance_token != 0U ||
            e->uninstalling) {
          continue;
        }
        if (e->id >= before_id) continue;
        if (!entry_matches_view(*e, view)) continue;
        if (cb_count == kChunkSize) {
          progressed = true;
          break;
        }
        const int32_t rc =
            teardown_installed_entry_locked(e, true, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES);
        if (rc == YUKIIHOOK_C_CONCURRENT_UNSAFE || rc == YUKIIHOOK_C_PATCH_REJECTED) {
          before_id = e->id;
          continue;
        }
        progressed = true;
        void* old_addr = e->resolved_addr;
        const bool fire_unloaded = reset_entry_on_unload(e);
        if (fire_unloaded && e->callback != nullptr) {
          retain_symbol_hook(e);
          cbs[cb_count++] = {e, e->callback, e->user_data, YUKIIHOOK_C_SYM_EVENT_UNLOADED,
                             0, old_addr,    nullptr};
        }
      }
    }
    for (size_t i = 0U; i != cb_count; ++i) {
      if (g_dlclose_scope_table.active_on_current_thread()) {
        enqueue_dlclose_deferred_cb(cbs[i]);
      } else {
        invoke_and_release_callback(cbs[i]);
      }
    }
    if (!progressed) break;
  }
  invalidate_elf_gaps_in_range(view.mapping_start, view.mapping_size, 0U);
#if defined(__arm__)
  arm32_deflector::invalidate_range(view.mapping_start, view.mapping_size, 0U);
#endif
  {
    bounds_detail::ParsedVma vma{};
    if (bounds_detail::query_covering_vma(view.mapping_start, &vma) && vma.inode != 0ULL) {
      sym_cache::invalidate_cached_inode(vma.dev_major, vma.dev_minor, vma.inode);
    }
  }
}
#endif

void SymbolHookManager::process_dlclose() noexcept {
#if defined(__ANDROID__) && YUKIIHOOK_ARCH_SUPPORTED
  if (monitor_dtor_target_.load(std::memory_order_acquire) == nullptr) {
    g_constructed_soinfo_cache.invalidate_all();
  }
#endif
  uint64_t after_id = 0U;
  for (;;) {
    ActiveMappedCheck items[kChunkSize]{};
    size_t count = 0U;

    {
      arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
      for (yukiihook_c_symbol_hook* e = entries_; e != nullptr; e = e->next) {
        if (e->state != YUKIIHOOK_C_SYM_STATE_INSTALLED || e->uninstalling || e->id <= after_id) {
          continue;
        }
        if (count == kChunkSize) {
          size_t max_idx = 0U;
          for (size_t k = 1U; k != kChunkSize; ++k) {
            if (items[k].id > items[max_idx].id) max_idx = k;
          }
          if (e->id >= items[max_idx].id) continue;
          items[max_idx] = ActiveMappedCheck::from_entry(*e);
        } else {
          items[count++] = ActiveMappedCheck::from_entry(*e);
        }
      }
    }

    if (count == 0U) break;
    uint64_t max_seen = after_id;
    for (size_t i = 0U; i != count; ++i) {
      if (items[i].id > max_seen) max_seen = items[i].id;
    }
    after_id = max_seen;

    check_active_mapped_batch(items, count);

    CallbackDispatch cbs[kChunkSize]{};
    size_t cb_count = 0U;
    {
      image_provider_detail::AmbientOpScope prov_op_scope;
      arena::LockGuard<arena::InternalMutex> op_lock(op_mutex_);
      MonitorGuard guard;
      for (size_t i = 0U; i != count; ++i) {
        if (items[i].still_mapped) continue;
        yukiihook_c_symbol_hook* e = find_by_id_locked(items[i].id);
        if (e == nullptr || e->state != YUKIIHOOK_C_SYM_STATE_INSTALLED || e->uninstalling) {
          continue;
        }
        if (e->resolved_addr != items[i].resolved_addr || e->dso_base != items[i].dso_base ||
            e->dso_end != items[i].dso_end || e->instance_token != items[i].instance_token) {
          continue;
        }
        if (e->dso_end > e->dso_base) {
          invalidate_elf_gaps_in_range(e->dso_base, e->dso_end - e->dso_base, e->instance_token);
#if defined(__arm__)
          arm32_deflector::invalidate_range(e->dso_base, e->dso_end - e->dso_base,
                                            e->instance_token);
#endif
          purge_unmapped_orphans_in_range(e->dso_base, e->dso_end - e->dso_base, e->instance_token);
        }
        if (e->have_vma_id && e->vma_inode != 0ULL) {
          sym_cache::invalidate_cached_inode(e->vma_dev_major, e->vma_dev_minor, e->vma_inode);
        }
        void* old_addr = e->resolved_addr;
        if (teardown_installed_entry_locked(e, false, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES) ==
            YUKIIHOOK_C_CONCURRENT_UNSAFE)
          continue;
        const bool fire_unloaded = reset_entry_on_unload(e);
        if (fire_unloaded && e->callback != nullptr && cb_count < kChunkSize) {
          retain_symbol_hook(e);
          cbs[cb_count++] = {e, e->callback, e->user_data, YUKIIHOOK_C_SYM_EVENT_UNLOADED,
                             0, old_addr,    nullptr};
        }
      }
    }

    for (size_t i = 0U; i != cb_count; ++i) {
      invoke_and_release_callback(cbs[i]);
    }

    if (count < kChunkSize) break;
  }
  sync_system_images_for_observers();
}

#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
static ClosingSymbol* merge_closing_lists_by_epoch(ClosingSymbol* a, ClosingSymbol* b) noexcept {
  ClosingSymbol* result = nullptr;
  ClosingSymbol** tail = &result;
  while (a != nullptr && b != nullptr) {
    const bool a_before_b =
        (a->epoch < b->epoch) || (a->epoch == b->epoch && a->query.id < b->query.id);
    ClosingSymbol*& next_pick = a_before_b ? a : b;
    *tail = next_pick;
    tail = &next_pick->next;
    next_pick = next_pick->next;
  }
  *tail = (a != nullptr) ? a : b;
  return result;
}

static void sort_closing_batch_by_epoch(ClosingSymbol** head) noexcept {
  if (head == nullptr || *head == nullptr || (*head)->next == nullptr) return;
  ClosingSymbol* slow = *head;
  ClosingSymbol* fast = (*head)->next;
  while (fast != nullptr && fast->next != nullptr) {
    slow = slow->next;
    fast = fast->next->next;
  }
  ClosingSymbol* right = slow->next;
  slow->next = nullptr;
  ClosingSymbol* left = *head;
  sort_closing_batch_by_epoch(&left);
  sort_closing_batch_by_epoch(&right);
  *head = merge_closing_lists_by_epoch(left, right);
}

bool SymbolHookManager::prepare_native_dlclose(void* handle, ClosingSymbol** batch) noexcept {
  if (batch == nullptr) return false;
  *batch = nullptr;
  if (handle == nullptr || handle == RTLD_DEFAULT || handle == RTLD_NEXT) return true;
  MonitorGuard guard;
  void* main_handle = ::dlopen(nullptr, RTLD_NOW | RTLD_LOCAL);
  if (main_handle != nullptr) {
    const bool is_main = (handle == main_handle);
    (void)symbol_native_source_pin_close(main_handle);
    if (is_main) return true;
  }
  const uintptr_t auxv_phdr = static_cast<uintptr_t>(::getauxval(AT_PHDR));
  const unsigned long auxv_phnum = ::getauxval(AT_PHNUM);
  struct InstallingTarget {
    uintptr_t addr = 0U;
    InstallingTarget* next = nullptr;
  };
  InstallingTarget* installing_targets = nullptr;
  struct InstallingTargetGuard {
    InstallingTarget** head = nullptr;
    ~InstallingTargetGuard() {
      if (head == nullptr) return;
      InstallingTarget* cur = *head;
      while (cur != nullptr) {
        InstallingTarget* next = cur->next;
        arena::free_obj(cur);
        cur = next;
      }
    }
  } installing_guard{&installing_targets};
  {
    arena::LockGuard<arena::InternalMutex> op_lock(op_mutex_);
    arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
    for (auto* entry = entries_; entry != nullptr; entry = entry->next) {
      if (entry->installing && entry->installing_instance_token == 0U &&
          (entry->installing_target_addr != nullptr ||
           entry->installing_dso_base < entry->installing_dso_end)) {
        auto* inst = arena::alloc_obj<InstallingTarget>();
        if (inst == nullptr) return false;
        inst->addr =
            entry->installing_target_addr != nullptr
                ? clean_code_address(reinterpret_cast<uintptr_t>(entry->installing_target_addr))
                : entry->installing_dso_base;
        inst->next = installing_targets;
        installing_targets = inst;
      }
      if (entry->state != YUKIIHOOK_C_SYM_STATE_INSTALLED || entry->instance_token != 0U ||
          entry->dso_end <= entry->dso_base || entry->symbol_addr == nullptr)
        continue;
      if ((auxv_phdr != 0U && auxv_phnum != 0U && entry->dso_phdr != nullptr &&
           reinterpret_cast<uintptr_t>(entry->dso_phdr) == auxv_phdr &&
           entry->dso_phnum == auxv_phnum) ||
          alloc_detail::is_immortal_system_elf(entry->dso_image_name, entry->dso_load_bias,
                                               static_cast<const ElfW(Phdr)*>(entry->dso_phdr),
                                               entry->dso_phnum)) {
        continue;
      }
      auto* item = arena::alloc_obj<ClosingSymbol>();
      if (item == nullptr) return false;
      retain_symbol_hook(entry);
      item->entry = entry;
      item->epoch = entry->install_epoch;
      item->mapping = ActiveMappedCheck::from_entry(*entry);
      item->symbol_address = entry->symbol_addr;
      item->was_notified = entry->notified_installed;
      fill_pending_item_from_entry(item->query, *entry);
      item->next = *batch;
      *batch = item;
    }
  }
  for (const auto* inst = installing_targets; inst != nullptr; inst = inst->next) {
    if (x64_source::handle_references_image(handle, inst->addr) !=
        x64_source::HandleRefResult::kNo) {
      return false;
    }
  }
  // A handle-owned lookup proves that closing this loader handle can release
  // the source image or a dependency containing that exact definition. A
  // surviving image is reactivated below without generating unload events.
  for (auto* item = *batch; item != nullptr; item = item->next) {
    item->matched = dlsym(handle, item->query.sym_name) == item->symbol_address;
    if (!item->matched) {
      const auto ref = x64_source::handle_references_image(
          handle, reinterpret_cast<uintptr_t>(item->mapping.resolved_addr));
      if (ref == x64_source::HandleRefResult::kIndeterminate) return false;
      item->matched = (ref == x64_source::HandleRefResult::kYes);
    }
  }
  for (auto* item = *batch; item != nullptr; item = item->next) {
    if (item->matched) continue;
    for (const auto* witness = *batch; witness != nullptr; witness = witness->next) {
      if (witness->matched && witness->mapping.dso_base == item->mapping.dso_base &&
          witness->mapping.dso_end == item->mapping.dso_end) {
        item->matched = true;
        break;
      }
    }
  }
  bool any_suspended = false;
  {
    image_provider_detail::AmbientOpScope scope;
    arena::LockGuard<arena::InternalMutex> op_lock(op_mutex_);
    // Dry-run check across the entire matched batch before tearing down any
    // entry so uncommitted transaction entries and in-flight operations stay
    // intact (queue, callbacks, and pre-publish slots) if close must fail.
    {
      arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
      for (auto* item = *batch; item != nullptr; item = item->next) {
        if (!item->matched) continue;
        auto* entry = find_by_id_locked(item->query.id);
        if (entry != item->entry || entry->install_epoch != item->epoch ||
            entry->state != YUKIIHOOK_C_SYM_STATE_INSTALLED)
          continue;
        if (entry->installing || entry->uninstalling || entry_owned_by_tx_locked(*entry)) {
          return false;
        }
      }
    }
    ScopedSuspendTransaction suspend_tx;
    for (auto* item = *batch; item != nullptr; item = item->next) {
      if (!item->matched) continue;
      auto* entry = find_by_id_locked(item->query.id);
      if (entry != item->entry || entry->install_epoch != item->epoch ||
          entry->state != YUKIIHOOK_C_SYM_STATE_INSTALLED)
        continue;
      {
        arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
        if (entry->installing || entry->uninstalling || entry_owned_by_tx_locked(*entry)) {
          return false;
        }
        ++entry->suppress_rehook_count;
      }
      void* const restored_target = entry->resolved_addr;
      const int32_t rc =
          teardown_installed_entry_locked(entry, true, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES);
      if (rc != YUKIIHOOK_C_SUCCESS && rc != YUKIIHOOK_C_NOT_FOUND) {
        bool detached_failed = false;
        {
          arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
          if (entry->suppress_rehook_count != 0U) --entry->suppress_rehook_count;
          const bool inner_detached = entry->direct_hook == nullptr &&
                                      entry->chain_node == nullptr &&
                                      entry->listener_handle == nullptr;
          if (inner_detached) {
            if (entry->orig_relay != nullptr &&
                __atomic_load_n(&entry->orig_relay->target, __ATOMIC_ACQUIRE) != nullptr) {
              entry->orig_relay->pinned_live = true;
            }
            clear_entry_inactive_metadata_locked(entry);
            entry->resolved_addr = restored_target;
            entry->original = nullptr;
            entry->install_epoch = ++next_install_epoch_;
            entry->last_error = rc;
            entry->state = YUKIIHOOK_C_SYM_STATE_FAILED;
            detached_failed = true;
          }
        }
        if (detached_failed) {
          item->teardown_failed = true;
          item->teardown_error = rc;
          item->teardown_resolved = restored_target;
        }
        return false;
      }
      {
        arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
        set_installing_state_locked(entry, raw_sys::sys_gettid(), entry->instance_token,
                                    entry->dso_base, entry->dso_end, restored_target,
                                    entry->target_is_anonymous);
        if (entry->orig_relay != nullptr && restored_target != nullptr) {
          __atomic_store_n(&entry->orig_relay->target, restored_target, __ATOMIC_RELEASE);
        } else {
          entry->original = nullptr;
        }
        entry->state = YUKIIHOOK_C_SYM_STATE_PENDING;
      }
      item->suspended = true;
      any_suspended = true;
    }
  }
  if (!any_suspended) return true;
  // Reclaim only retired owners inside closing image spans so closing an image
  // never overrides MANUAL_ONLY or grace-period policies on unrelated hooks.
  for (const auto* item = *batch; item != nullptr; item = item->next) {
    if (!item->suspended || item->mapping.dso_base >= item->mapping.dso_end) continue;
    bool already_drained = false;
    for (const auto* prev = *batch; prev != item; prev = prev->next) {
      if (prev->suspended && prev->mapping.dso_base == item->mapping.dso_base &&
          prev->mapping.dso_end == item->mapping.dso_end) {
        already_drained = true;
        break;
      }
    }
    if (already_drained) continue;
    for (;;) {
#if YUKIIHOOK_ARCH_X64
      if (!engine_internal::x64_inline_retired_source_in_use(item->mapping.dso_base,
                                                             item->mapping.dso_end))
        break;
      if (engine_internal::drain_x64_inline_retired_in_range(item->mapping.dso_base,
                                                             item->mapping.dso_end) == 0U)
        break;
#else
      if (!engine_internal::x86_inline_retired_source_in_use(item->mapping.dso_base,
                                                             item->mapping.dso_end))
        break;
      if (engine_internal::drain_x86_inline_retired_in_range(item->mapping.dso_base,
                                                             item->mapping.dso_end) == 0U)
        break;
#endif
    }
  }
  for (const auto* item = *batch; item != nullptr; item = item->next) {
    if (!item->suspended) continue;
#if YUKIIHOOK_ARCH_X64
    const bool in_use = engine_internal::x64_inline_retired_source_in_use(item->mapping.dso_base,
                                                                          item->mapping.dso_end);
#else
    const bool in_use = engine_internal::x86_inline_retired_source_in_use(item->mapping.dso_base,
                                                                          item->mapping.dso_end);
#endif
    if (in_use) return false;
  }
  return true;
}

void SymbolHookManager::finish_native_dlclose(ClosingSymbol* batch, bool closed) noexcept {
  if (batch == nullptr) return;
  sort_closing_batch_by_epoch(&batch);
  // Snapshot every old image before invoking any UNLOADED callback: callbacks
  // may reload the same pathname and reuse its virtual address immediately.
  for (auto* item = batch; item != nullptr; item = item->next) {
    if (!item->suspended) continue;
    MonitorGuard guard;
    if (closed)
      check_active_mapped_batch(&item->mapping, 1U);
    else
      item->mapping.still_mapped = true;
    if (item->mapping.still_mapped) resolve_pending_batch(&item->query, 1U, false);
  }
  bool suspended_any = false;
  ClosingSymbol* failed_items = nullptr;
  ClosingSymbol* failed_tail = nullptr;
  while (batch != nullptr) {
    ClosingSymbol* item = batch;
    batch = item->next;
    item->next = nullptr;
    if (item->suspended) {
      suspended_any = true;
      CallbackDispatch cb{};
      EffDsoResolveReq eff_req{};
      {
        image_provider_detail::AmbientOpScope scope;
        arena::LockGuard<arena::InternalMutex> op_lock(op_mutex_);
        MonitorGuard guard;
        ScopedSuspendTransaction suspend_tx;
        auto* entry = find_by_id_locked(item->query.id);
        if (entry == item->entry) {
          {
            arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
            clear_installing_state_locked(entry);
            if (entry->suppress_rehook_count != 0U) --entry->suppress_rehook_count;
          }
          if (entry->abandoned.load(std::memory_order_acquire)) {
            {
              arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
              if (entry->orig_relay != nullptr && !entry->orig_relay->pinned_live &&
                  !relay_has_active_calls(entry->orig_relay)) {
                __atomic_store_n(&entry->orig_relay->target, nullptr, __ATOMIC_RELEASE);
              }
#endif
              clear_entry_inactive_metadata_locked(entry);
              entry->resolved_addr = nullptr;
            }
            unlink_entry_locked(entry);
            release_symbol_hook(entry);
          } else if (item->mapping.still_mapped) {
            (void)activate_resolved_entry_locked(entry, item->query, nullptr, &cb, 0U, &eff_req,
                                                 false, item->was_notified);
          } else {
            void* old_address = entry->resolved_addr;
            const bool notify = reset_entry_on_unload(entry);
            if (notify && item->was_notified && entry->callback != nullptr) {
              retain_symbol_hook(entry);
              cb = {entry,
                    entry->callback,
                    entry->user_data,
                    YUKIIHOOK_C_SYM_EVENT_UNLOADED,
                    YUKIIHOOK_C_SUCCESS,
                    old_address,
                    nullptr};
            }
          }
        }
      }
      release_pending_batch_leases(&item->query, 1U);
      if (eff_req.entry_id != 0U) resolve_effective_dso_unlocked(&eff_req, 1U, false);
      invoke_and_release_callback(cb);
    } else if (item->teardown_failed) {
      if (failed_tail != nullptr) {
        failed_tail->next = item;
      } else {
        failed_items = item;
      }
      failed_tail = item;
      continue;
    }
    release_symbol_hook(item->entry);
    arena::free_obj(item);
  }
  while (failed_items != nullptr) {
    ClosingSymbol* item = failed_items;
    failed_items = item->next;
    CallbackDispatch cb{};
    {
      arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
      yukiihook_c_symbol_hook* entry = item->entry;
      if (entry != nullptr && !entry->abandoned.load(std::memory_order_acquire) &&
          !entry->unlinked && entry->callback != nullptr) {
        retain_symbol_hook(entry);
        cb = {entry,
              entry->callback,
              entry->user_data,
              YUKIIHOOK_C_SYM_EVENT_INSTALL_FAILED,
              item->teardown_error,
              item->teardown_resolved,
              nullptr};
      }
    }
    invoke_and_release_callback(cb);
    release_symbol_hook(item->entry);
    arena::free_obj(item);
  }
  if (suspended_any) process_dlopen(false);
}
#endif

void SymbolHookManager::shutdown_monitor() noexcept {
  image_provider_detail::AmbientOpScope prov_op_scope;
  arena::LockGuard<arena::InternalMutex> op_lock(op_mutex_);
  MonitorGuard guard;
  {
    arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
    if (monitor_operation_) return;
    monitor_operation_ = true;
  }
  {
    const NativeManagerUnlock unlocked(op_mutex_);
    ScopedSuspendTransaction suspend_tx;
    auto unhook_slot = [](std::atomic<void*>& target_atom, void*& handler) noexcept {
      void* target = target_atom.load(std::memory_order_acquire);
      if (target == nullptr) return;
      int32_t rc = YUKIIHOOK_C_CONCURRENT_UNSAFE;
      for (unsigned attempt = 0U; attempt != 20U; ++attempt) {
        rc = chain_hook_uninstall(target, handler, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES);
        if (rc != YUKIIHOOK_C_CONCURRENT_UNSAFE) break;
        raw_sys::sys_sched_yield();
      }
      if (rc == YUKIIHOOK_C_SUCCESS || rc == YUKIIHOOK_C_NOT_FOUND) {
        target_atom.store(nullptr, std::memory_order_release);
        handler = nullptr;
      }
    };
    unhook_slot(monitor_ctor_target_, monitor_ctor_handler_);
    unhook_slot(monitor_dtor_target_, monitor_dtor_handler_);
    unhook_slot(monitor_dlopen_target_, monitor_dlopen_handler_);
    unhook_slot(monitor_dlopen_ext_target_, monitor_dlopen_ext_handler_);
    unhook_slot(monitor_dlclose_target_, monitor_dlclose_handler_);
  }
#if defined(__ANDROID__) && YUKIIHOOK_ARCH_SUPPORTED
  g_constructed_soinfo_cache.invalidate_all();
#endif
  const bool still_active = monitor_ctor_target_.load(std::memory_order_acquire) != nullptr ||
                            monitor_dtor_target_.load(std::memory_order_acquire) != nullptr ||
                            monitor_dlopen_target_.load(std::memory_order_acquire) != nullptr ||
                            monitor_dlopen_ext_target_.load(std::memory_order_acquire) != nullptr ||
                            monitor_dlclose_target_.load(std::memory_order_acquire) != nullptr;
  arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
  monitor_operation_ = false;
  monitor_initialized_ = still_active;
  if (!still_active) monitor_mode_ = YUKIIHOOK_C_LINKER_MONITOR_UNINITIALIZED;
}

[[nodiscard]] int32_t SymbolHookManager::query_monitor_info(
    yukiihook_c_linker_monitor_info* out_info) noexcept {
  if (out_info == nullptr) return YUKIIHOOK_C_NULL_POINTER;
  if (out_info->struct_size != sizeof(*out_info)) return YUKIIHOOK_C_INVALID_ARGUMENT;
  const bool have_provider = image_provider_detail::has_provider();
  const uint32_t api = detect_android_api_level();
  const bool native_supported = native_linker_monitor_supported_by_platform();
  arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
  uint32_t mask = 0U;
  if (monitor_ctor_target_.load(std::memory_order_acquire) != nullptr)
    mask |= YUKIIHOOK_C_LINKER_HOOK_CTOR;
  if (monitor_dtor_target_.load(std::memory_order_acquire) != nullptr)
    mask |= YUKIIHOOK_C_LINKER_HOOK_DTOR;
  if (monitor_dlopen_target_.load(std::memory_order_acquire) != nullptr)
    mask |= YUKIIHOOK_C_LINKER_HOOK_DLOPEN;
  if (monitor_dlopen_ext_target_.load(std::memory_order_acquire) != nullptr)
    mask |= YUKIIHOOK_C_LINKER_HOOK_DLOPEN_EXT;
  if (monitor_dlclose_target_.load(std::memory_order_acquire) != nullptr)
    mask |= YUKIIHOOK_C_LINKER_HOOK_DLCLOSE;
  uint32_t mode = monitor_mode_;
  if (mask != 0U) {
    mode = YUKIIHOOK_C_LINKER_MONITOR_NATIVE_ACTIVE;
  } else if (!native_supported) {
    mode = have_provider ? YUKIIHOOK_C_LINKER_MONITOR_PROVIDER_ONLY
                         : YUKIIHOOK_C_LINKER_MONITOR_UNSUPPORTED_API;
  }
  out_info->min_native_api = YUKIIHOOK_ANDROID_NATIVE_LINKER_MIN_API;
  out_info->detected_api = api;
  out_info->mode = mode;
  out_info->has_image_provider = have_provider ? 1U : 0U;
  out_info->native_hooks_mask = mask;
  return YUKIIHOOK_C_SUCCESS;
}

void SymbolHookManager::free_seen_system_images(SeenSystemImage* head) noexcept {
  while (head != nullptr) {
    SeenSystemImage* next = head->next;
    arena::free_obj(head);
    head = next;
  }
}

SymbolHookManager::SystemImageSnapshot SymbolHookManager::snapshot_live_system_images() noexcept {
  SystemImageSnapshot snap{};
  (void)system_phdr::iterate(
      [](struct dl_phdr_info* info, size_t size, void* raw) -> int {
        if (info == nullptr || info->dlpi_phdr == nullptr || info->dlpi_phnum == 0U) return 0;
        auto* st = static_cast<SystemImageSnapshot*>(raw);
        if (!st->have_gen) {
          extract_dlpi_counters(info, size, &st->adds, &st->subs, &st->have_gen);
        }
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
        if (x64_carrier::is_carrier_phdr_image(static_cast<uintptr_t>(info->dlpi_addr),
                                               info->dlpi_phdr, info->dlpi_phnum)) {
          return 0;
        }
#endif
        uintptr_t min_addr = UINTPTR_MAX;
        uintptr_t max_addr = 0U;
        compute_phdr_span(static_cast<uintptr_t>(info->dlpi_addr), info->dlpi_phdr,
                          info->dlpi_phnum, &min_addr, &max_addr);
        if (min_addr >= max_addr) return 0;
        auto* node = arena::alloc_obj<SeenSystemImage>();
        if (node == nullptr) return 0;
        node->load_bias = static_cast<uintptr_t>(info->dlpi_addr);
        node->mapping_start = min_addr;
        node->mapping_size = max_addr - min_addr;
        node->program_headers = info->dlpi_phdr;
        node->program_header_count = info->dlpi_phnum;
        if (info->dlpi_name != nullptr && info->dlpi_name[0] != '\0') {
          size_t nlen = strlen(info->dlpi_name);
          if (nlen >= sizeof(node->name)) nlen = sizeof(node->name) - 1U;
          memcpy(node->name, info->dlpi_name, nlen);
          node->name[nlen] = '\0';
        }
        node->next = st->head;
        st->head = node;
        return 0;
      },
      &snap);
  return snap;
}

void SymbolHookManager::sync_system_images_for_observers() noexcept {
  SeenSystemImage* newly_loaded = nullptr;
  SeenSystemImage* newly_unmapped = nullptr;

  bool synced = false;
  for (unsigned attempt = 0U; attempt != 4U; ++attempt) {
    uint64_t seq_before = 0U;
    {
      arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
      if (observers_ == nullptr) return;
      seq_before = sys_image_mutation_seq_;
    }
    // Snapshot via dl_iterate_phdr outside sync_sys_mutex_ to prevent ABBA with g_dl_mutex.
    const SystemImageSnapshot snap = snapshot_live_system_images();
    SeenSystemImage* live_head = snap.head;

    {
      arena::LockGuard<arena::InternalMutex> sync_lock(sync_sys_mutex_);
      arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
      if (observers_ == nullptr) {
        free_seen_system_images(live_head);
        return;
      }
      if (sys_image_mutation_seq_ != seq_before) {
        free_seen_system_images(live_head);
        continue;
      }
      if (snap.have_gen && seen_have_dlpi_gen_ &&
          (snap.adds < seen_dlpi_adds_ || snap.subs < seen_dlpi_subs_)) {
        free_seen_system_images(live_head);
        return;
      }
      if (snap.have_gen) {
        seen_dlpi_adds_ = snap.adds;
        seen_dlpi_subs_ = snap.subs;
        seen_have_dlpi_gen_ = true;
      }
      for (SeenSystemImage* s = seen_sys_images_; s != nullptr; s = s->next) {
        s->still_present = false;
      }
      SeenSystemImage* cur = live_head;
      while (cur != nullptr) {
        SeenSystemImage* next = cur->next;
        cur->next = nullptr;
        bool matched = false;
        for (SeenSystemImage* s = seen_sys_images_; s != nullptr; s = s->next) {
          if (s->load_bias == cur->load_bias && s->mapping_start == cur->mapping_start &&
              s->mapping_size == cur->mapping_size && s->program_headers == cur->program_headers &&
              s->program_header_count == cur->program_header_count &&
              strcmp(s->name, cur->name) == 0) {
            s->still_present = true;
            matched = true;
            break;
          }
        }
        if (matched) {
          arena::free_obj(cur);
        } else {
          auto* clone = arena::alloc_obj<SeenSystemImage>(*cur);
          cur->still_present = true;
          cur->next = seen_sys_images_;
          seen_sys_images_ = cur;
          if (clone != nullptr) {
            clone->next = newly_loaded;
            newly_loaded = clone;
          }
        }
        cur = next;
      }

      SeenSystemImage* prev = nullptr;
      SeenSystemImage* s = seen_sys_images_;
      while (s != nullptr) {
        SeenSystemImage* next = s->next;
        if (!s->still_present) {
          if (prev == nullptr)
            seen_sys_images_ = next;
          else
            prev->next = next;
          s->next = newly_unmapped;
          newly_unmapped = s;
        } else {
          prev = s;
        }
        s = next;
      }
      if (newly_loaded != nullptr || newly_unmapped != nullptr) {
        ++sys_image_mutation_seq_;
      }
      synced = true;
      break;
    }
  }
  if (!synced) return;

  // Broadcast callbacks completely unlocked so observers calling dlopen/dlclose cannot
  // self-deadlock.
  for (SeenSystemImage* item = newly_loaded; item != nullptr; item = item->next) {
    yukiihook_c_image_view view{};
    view.struct_size = sizeof(view);
    view.flags = YUKIIHOOK_C_IMAGE_FLAG_FILE_BACKED | YUKIIHOOK_C_IMAGE_FLAG_SYSTEM;
    view.instance_token = 0U;
    view.namespace_id = 0U;
    view.load_bias = item->load_bias;
    view.mapping_start = item->mapping_start;
    view.mapping_size = item->mapping_size;
    view.program_headers = item->program_headers;
    view.program_header_count = item->program_header_count;
    view.name = item->name;
    (void)broadcast_image_event(YUKIIHOOK_C_IMAGE_EVENT_PRE_INIT, view);
  }
  free_seen_system_images(newly_loaded);

  for (SeenSystemImage* item = newly_unmapped; item != nullptr; item = item->next) {
    purge_unmapped_orphans_in_range(item->mapping_start, item->mapping_size, 0U);
    yukiihook_c_image_view view{};
    view.struct_size = sizeof(view);
    view.flags = YUKIIHOOK_C_IMAGE_FLAG_FILE_BACKED | YUKIIHOOK_C_IMAGE_FLAG_SYSTEM;
    view.instance_token = 0U;
    view.namespace_id = 0U;
    view.load_bias = item->load_bias;
    view.mapping_start = item->mapping_start;
    view.mapping_size = item->mapping_size;
    view.program_headers = nullptr;
    view.program_header_count = 0U;
    view.name = item->name;
    (void)broadcast_image_event(YUKIIHOOK_C_IMAGE_EVENT_UNMAPPED, view);
  }
  free_seen_system_images(newly_unmapped);
}

[[nodiscard]] int32_t SymbolHookManager::broadcast_image_event(
    uint32_t event, const yukiihook_c_image_view& view) noexcept {
  int32_t result = YUKIIHOOK_C_SUCCESS;
  uint64_t after_id = 0U;
  const pid_t self_tid = raw_sys::sys_gettid();
  for (;;) {
    yukiihook_c_image_observer* batch[kChunkSize]{};
    size_t count = 0U;
    {
      arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
      for (yukiihook_c_image_observer* o = observers_; o != nullptr; o = o->next) {
        if (!o->active.load(std::memory_order_acquire) || o->id <= after_id) continue;
        if (count == kChunkSize) {
          size_t max_idx = 0U;
          for (size_t k = 1U; k != kChunkSize; ++k) {
            if (batch[k]->id > batch[max_idx]->id) max_idx = k;
          }
          if (o->id >= batch[max_idx]->id) continue;
          release_image_observer(batch[max_idx]);
          retain_image_observer(o);
          batch[max_idx] = o;
        } else {
          retain_image_observer(o);
          batch[count++] = o;
        }
      }
    }
    if (count == 0U) break;
    uint64_t max_seen = after_id;
    for (size_t i = 0U; i != count; ++i) {
      if (batch[i]->id > max_seen) max_seen = batch[i]->id;
      ActiveObserverCall call_node{self_tid, nullptr};
      bool should_run = false;
      if (batch[i]->callback != nullptr) {
        arena::LockGuard<arena::InternalMutex> cb_lock(batch[i]->cb_mutex);
        if (batch[i]->active.load(std::memory_order_relaxed)) {
          call_node.next = batch[i]->active_calls;
          batch[i]->active_calls = &call_node;
          should_run = true;
        }
      }
      if (should_run) {
        const int32_t rc = batch[i]->callback(event, &view, batch[i]->user_data);
        if (rc != YUKIIHOOK_C_SUCCESS && result == YUKIIHOOK_C_SUCCESS) {
          result = rc;
        }
        arena::LockGuard<arena::InternalMutex> cb_lock(batch[i]->cb_mutex);
        ActiveObserverCall** pp = &batch[i]->active_calls;
        while (*pp != nullptr) {
          if (*pp == &call_node) {
            *pp = call_node.next;
            break;
          }
          pp = &(*pp)->next;
        }
      }
      release_image_observer(batch[i]);
    }
    after_id = max_seen;
    if (count < kChunkSize) break;
  }
  return result;
}

void SymbolHookManager::ensure_monitor_locked() noexcept {
  {
    arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
    if (monitor_initialized_ || monitor_operation_) return;
    monitor_operation_ = true;
  }
#if YUKIIHOOK_ARCH_SUPPORTED
  // Suspend any caller transaction so internal Linker Monitor hooks commit immediately and are
  // never rolled back by `abort_transaction()`.
  bool all_ok = true;
  {
    const NativeManagerUnlock unlocked(op_mutex_);
    ScopedSuspendTransaction suspend_tx;
    auto install_slot = [&](void* sym_target, void* handler, void** orig_slot,
                            std::atomic<void*>& tracked_t, void*& tracked_h) noexcept {
      if (sym_target == nullptr || tracked_t.load(std::memory_order_acquire) != nullptr) return;
      yukiihook_c_install_options opts{};
      opts.struct_size = sizeof(opts);
      opts.flags = YUKIIHOOK_C_INSTALL_PREFER_RELATIVE;
      opts.pre_publish_trampoline_slot = orig_slot;
      int32_t rc = YUKIIHOOK_C_CONCURRENT_UNSAFE;
      for (unsigned attempt = 0U; attempt != 12U; ++attempt) {
        rc = chain_hook_install(sym_target, handler, &opts, orig_slot, true);
        if (rc != YUKIIHOOK_C_CONCURRENT_UNSAFE) break;
        raw_sys::sys_sched_yield();
      }
      if (rc == YUKIIHOOK_C_SUCCESS) {
        tracked_h = handler;
        tracked_t.store(sym_target, std::memory_order_release);
      } else {
        all_ok = false;
      }
    };

    void* ctor_sym = g_linker_syms.soinfo_call_constructors.load(std::memory_order_acquire);
    install_slot(ctor_sym, reinterpret_cast<void*>(hook_soinfo_call_constructors),
                 &g_orig_call_constructors, monitor_ctor_target_, monitor_ctor_handler_);

#if defined(__ANDROID__)
    void* dtor_sym = g_linker_syms.soinfo_call_destructors.load(std::memory_order_acquire);
    install_slot(dtor_sym, reinterpret_cast<void*>(hook_soinfo_call_destructors),
                 &g_orig_call_destructors, monitor_dtor_target_, monitor_dtor_handler_);
#endif

    void* loader_open = g_linker_syms.loader_dlopen.load(std::memory_order_acquire);
    void* loader_open_ext = g_linker_syms.loader_dlopen_ext.load(std::memory_order_acquire);
    void* loader_close = g_linker_syms.loader_dlclose.load(std::memory_order_acquire);
    if (loader_open != nullptr) {
      install_slot(loader_open, reinterpret_cast<void*>(hook_loader_dlopen), &g_orig_loader_dlopen,
                   monitor_dlopen_target_, monitor_dlopen_handler_);
      if (loader_open_ext != nullptr && loader_open_ext != loader_open) {
        install_slot(loader_open_ext, reinterpret_cast<void*>(hook_loader_dlopen_ext),
                     &g_orig_loader_dlopen_ext, monitor_dlopen_ext_target_,
                     monitor_dlopen_ext_handler_);
      }
      install_slot(loader_close, reinterpret_cast<void*>(hook_dlclose), &g_orig_dlclose,
                   monitor_dlclose_target_, monitor_dlclose_handler_);
    } else {
      void* plain_open = g_linker_syms.plain_dlopen.load(std::memory_order_acquire);
      void* plain_open_ext = g_linker_syms.plain_dlopen_ext.load(std::memory_order_acquire);
      void* plain_close = g_linker_syms.plain_dlclose.load(std::memory_order_acquire);
      install_slot(plain_open, reinterpret_cast<void*>(hook_plain_dlopen), &g_orig_dlopen,
                   monitor_dlopen_target_, monitor_dlopen_handler_);
      if (plain_open_ext != nullptr && plain_open_ext != plain_open) {
        install_slot(plain_open_ext, reinterpret_cast<void*>(hook_plain_dlopen_ext),
                     &g_orig_dlopen_ext, monitor_dlopen_ext_target_, monitor_dlopen_ext_handler_);
      }
      install_slot(plain_close, reinterpret_cast<void*>(hook_dlclose), &g_orig_dlclose,
                   monitor_dlclose_target_, monitor_dlclose_handler_);
    }
  }
  const bool any_ready = monitor_ctor_target_.load(std::memory_order_acquire) != nullptr ||
                         monitor_dtor_target_.load(std::memory_order_acquire) != nullptr ||
                         monitor_dlopen_target_.load(std::memory_order_acquire) != nullptr ||
                         monitor_dlopen_ext_target_.load(std::memory_order_acquire) != nullptr ||
                         monitor_dlclose_target_.load(std::memory_order_acquire) != nullptr;
  arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
  monitor_operation_ = false;
  monitor_initialized_ = any_ready && all_ok;
  monitor_mode_ =
      any_ready ? YUKIIHOOK_C_LINKER_MONITOR_NATIVE_ACTIVE : YUKIIHOOK_C_LINKER_MONITOR_UNAVAILABLE;
#else
  arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
  monitor_operation_ = false;
  monitor_mode_ = YUKIIHOOK_C_LINKER_MONITOR_UNAVAILABLE;
#endif
}

void SymbolHookManager::resolve_effective_dso_unlocked(const EffDsoResolveReq* reqs, size_t count,
                                                       bool allow_provider,
                                                       bool allow_dl_iterate) noexcept {
  if (reqs == nullptr || count == 0U) return;
  for (size_t r = 0U; r != count; ++r) {
    if (reqs[r].entry_id == 0U || reqs[r].effective_target == nullptr) continue;
    const uintptr_t eff_raw =
        clean_code_address(reinterpret_cast<uintptr_t>(reqs[r].effective_target));
    uintptr_t eff_load_bias = 0U;
    uintptr_t eff_dso_base = 0U;
    uintptr_t eff_dso_end = 0U;
    const void* eff_dso_phdr = nullptr;
    size_t eff_dso_phnum = 0U;
    uint32_t eff_flags = 0U;
    char eff_name[256]{};
    uint64_t eff_instance_token = 0U;
    uint64_t eff_namespace_id = 0U;
    bool found_eff_dso = false;
    yukiihook_c_image_view eff_view{};
    char eff_prov_name[256]{};
    if (allow_provider && image_provider_detail::find_by_address_copy_name(
                              eff_raw, &eff_view, eff_prov_name, sizeof(eff_prov_name))) {
      eff_load_bias = eff_view.load_bias;
      eff_dso_base = eff_view.mapping_start;
      eff_dso_end = eff_view.mapping_start + eff_view.mapping_size;
      eff_dso_phdr = eff_view.program_headers;
      eff_dso_phnum = eff_view.program_header_count;
      eff_flags = eff_view.flags;
      copy_bounded_image_name(eff_name, eff_view.name);
      eff_instance_token = eff_view.instance_token;
      eff_namespace_id = eff_view.namespace_id;
      found_eff_dso = true;
    }
    if (!found_eff_dso && allow_dl_iterate) {
      DlOwnerResult ectx{};
      if (find_dl_owner_by_addr(eff_raw, &ectx)) {
        eff_load_bias = ectx.bias;
        eff_dso_base = ectx.base;
        eff_dso_end = ectx.end;
        eff_dso_phdr = ectx.phdr;
        eff_dso_phnum = ectx.phnum;
        eff_flags = YUKIIHOOK_C_IMAGE_FLAG_FILE_BACKED | YUKIIHOOK_C_IMAGE_FLAG_SYSTEM;
        memcpy(eff_name, ectx.name, sizeof(eff_name));
        eff_instance_token = 0U;
        eff_namespace_id = 0U;
        found_eff_dso = true;
      }
    }
    bool eff_have_vma = false;
    uint64_t eff_inode = 0ULL;
    uint32_t eff_dev_maj = 0U;
    uint32_t eff_dev_min = 0U;
    uint64_t eff_file_off = 0ULL;
    uint64_t eff_phdr_hash = 0ULL;
    bool eff_have_phdr_hash = false;
    if (eff_instance_token == 0U) {
      snapshot_vma_identity(eff_raw, &eff_have_vma, &eff_inode, &eff_dev_maj, &eff_dev_min,
                            &eff_file_off);
      if (found_eff_dso) {
        eff_have_phdr_hash = compute_phdr_table_hash(eff_dso_phdr, eff_dso_phnum, &eff_phdr_hash);
      }
    }
    image_provider_detail::AmbientOpScope prov_op_scope;
    arena::LockGuard<arena::InternalMutex> op_lock(op_mutex_);
    arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
    yukiihook_c_symbol_hook* e = find_by_id_locked(reqs[r].entry_id);
    if (e == nullptr || e->installing || e->uninstalling ||
        e->state != YUKIIHOOK_C_SYM_STATE_INSTALLED ||
        e->resolved_addr != reqs[r].effective_target) {
      continue;
    }
    e->have_vma_id = eff_have_vma;
    e->vma_inode = eff_inode;
    e->vma_dev_major = eff_dev_maj;
    e->vma_dev_minor = eff_dev_min;
    e->vma_file_offset = eff_file_off;
    if (found_eff_dso) {
      e->dso_load_bias = eff_load_bias;
      e->dso_base = eff_dso_base;
      e->dso_end = eff_dso_end;
      e->dso_phdr = eff_dso_phdr;
      e->dso_phnum = eff_dso_phnum;
      e->dso_image_flags = eff_flags;
      memcpy(e->dso_image_name, eff_name, sizeof(e->dso_image_name));
      e->instance_token = eff_instance_token;
      e->namespace_id = eff_namespace_id;
      e->phdr_hash = eff_phdr_hash;
      e->have_phdr_hash = eff_have_phdr_hash;
      e->target_is_anonymous = false;
    } else {
      e->have_phdr_hash = false;
      e->phdr_hash = 0ULL;
      e->target_is_anonymous = true;
    }
  }
}

}  // namespace yukiihook::detail::symbol_internal

namespace yukiihook::detail {

bool symbol_monitor_active_on_current_thread() noexcept {
  return symbol_internal::g_monitor_reentry_table.active_on_current_thread();
}

void symbol_monitor_bypass_enter() noexcept { symbol_internal::enter_monitor_reentry(); }

void symbol_monitor_bypass_leave() noexcept { symbol_internal::leave_monitor_reentry(); }

bool symbol_native_operation_allowed_on_current_thread() noexcept {
  return symbol_internal::g_native_operation_table.active_on_current_thread();
}

void* symbol_native_pin_begin(uintptr_t address) noexcept {
#if defined(__ANDROID__) && (YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86)
  auto* frames = symbol_internal::g_constructor_frames.find_current();
  if (frames != nullptr) {
    for (auto* frame = frames->top; frame != nullptr; frame = frame->previous) {
      if (address >= frame->image_begin && address < frame->image_end) {
        if (frame->native_pin_depth == SIZE_MAX) return nullptr;
        ++frame->native_pin_depth;
        return frame;
      }
    }
  }
#else
  (void)address;
#endif
  return nullptr;
}

void symbol_native_pin_end(void* token) noexcept {
#if defined(__ANDROID__) && (YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86)
  auto* frames = symbol_internal::g_constructor_frames.find_current();
  if (token != nullptr && frames != nullptr) {
    for (auto* frame = frames->top; frame != nullptr; frame = frame->previous) {
      if (frame == token) {
        if (frame->native_pin_depth != 0U) --frame->native_pin_depth;
        return;
      }
    }
  }
#else
  (void)token;
#endif
}

int symbol_native_source_pin_close(void* handle) noexcept {
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  auto* frames = symbol_internal::g_native_pin_close_frames.get_or_create();
  if (frames == nullptr) {
    errno = ENOMEM;
    return -1;
  }
  symbol_internal::NativePinCloseFrame frame{handle, true, frames->top};
  frames->top = &frame;
  const int result = ::dlclose(handle);
  frames->top = frame.previous;
  return result;
#else
  return ::dlclose(handle);
#endif
}

int32_t symbol_notify_image_event(uint32_t event, const yukiihook_c_image_view* view) noexcept {
  return symbol_internal::symbol_manager().notify_image_event(event, view);
}

int32_t register_image_observer(yukiihook_c_image_event_fn callback, void* user_data,
                                yukiihook_c_image_observer** out_handle) noexcept {
  return symbol_internal::symbol_manager().register_observer(callback, user_data, out_handle);
}

int32_t unregister_image_observer(yukiihook_c_image_observer* handle) noexcept {
  return symbol_internal::symbol_manager().unregister_observer(handle);
}

void linker_monitor_shutdown() noexcept { symbol_internal::symbol_manager().shutdown_monitor(); }

int32_t get_linker_monitor_info(yukiihook_c_linker_monitor_info* out_info) noexcept {
  return symbol_internal::symbol_manager().query_monitor_info(out_info);
}

void set_android_api_level_override_for_test(uint32_t api_level) noexcept {
  symbol_internal::g_test_api_override.store(api_level, std::memory_order_release);
}

void clear_android_api_level_override_for_test() noexcept {
  symbol_internal::g_test_api_override.store(UINT32_MAX, std::memory_order_release);
}

}  // namespace yukiihook::detail

#pragma GCC visibility pop

#endif  // YUKIIHOOK_ENABLE_SYMBOL_HOOK
