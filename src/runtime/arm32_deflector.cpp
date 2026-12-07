// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/arm32_deflector.hpp"

#if defined(__arm__)

#include <sys/mman.h>

#include <atomic>
#include <type_traits>

#include "arch/arm32.hpp"
#include "internal/arena.hpp"
#include "internal/bounds.hpp"
#include "internal/pool.hpp"
#include "internal/raw_sys.hpp"

namespace yukiihook::arm32_deflector {

namespace detail {
namespace {

constexpr uintptr_t kTombstoneKey = uintptr_t{1};

struct DeflectorSlot {
  // Even seq = quiescent snapshot; odd seq = writer mutating slot.
  std::atomic<uint32_t> seq{0U};
  // 0: never occupied; kTombstoneKey: reclaimed tombstone; otherwise (target_addr + 6) | 1.
  std::atomic<uintptr_t> return_key{0U};
  std::atomic<uintptr_t> target_callable{0U};
  uint64_t route_gen = 0ULL;
  uint32_t cave_id = 0U;
  bool retired = false;
  bool bypassed = false;
  uint64_t ready_ns = 0ULL;
  bool prev_bypassed_saved = false;
  uintptr_t prev_bypassed_target = 0U;
  uint64_t prev_bypassed_gen = 0ULL;
  uint32_t prev_bypassed_cave_id = 0U;
};

struct DeflectorChunk {
  static constexpr size_t kCap = 256U;
  DeflectorSlot slots[kCap]{};
  std::atomic<DeflectorChunk*> next{nullptr};
};

struct DeflectorCave {
  uint32_t id = 0U;
  uintptr_t addr = 0U;
  uint64_t pool_gen = 0U;
  uint64_t instance_token = 0U;
  uint64_t inode = 0ULL;
  uint32_t dev_major = 0U;
  uint32_t dev_minor = 0U;
  uintptr_t img_lo = 0U;
  uintptr_t img_hi = 0U;
  uint32_t ref_count = 0U;
  uint32_t bypassed_refs = 0U;
  uint64_t min_free_ns = 0ULL;
  bool pooled = false;
  bool is_mini = false;
  bool is_borrowed = false;
  bool immortal_system = false;
  bool dead_init_cave = false;
  bool invalidated = false;
};

struct CaveSegment {
  static constexpr size_t kCap = 64U;
  DeflectorCave caves[kCap]{};
  CaveSegment* next = nullptr;
};

struct PendingCaveRelease {
  void* addr = nullptr;
  uint64_t gen = 0U;
  bool pooled = false;
  bool is_mini = false;
  bool immediate = false;
};

struct PendingCaveBypassSync {
  void* addr = nullptr;
  uint64_t gen = 0U;
  bool pooled = false;
  bool is_mini = false;
  bool bypassed = false;
};

struct DeflectorRegistry {
  arena::InternalMutex mutex{};
  arena::InternalMutex bypass_sync_mutex{};
  std::atomic<uint32_t> has_entries{0U};
  uint32_t active_routes = 0U;
  uint32_t bypassed_routes = 0U;
  uint32_t retired_routes = 0U;
  uint32_t active_caves = 0U;
  uint32_t last_cave_id = 0U;
  uint64_t last_route_gen = 0ULL;
  DeflectorChunk inline_chunk{};
  CaveSegment inline_caves{};
};

static_assert(std::is_trivially_destructible_v<DeflectorRegistry>,
              "DeflectorRegistry must remain trivially destructible");

DeflectorRegistry& registry() noexcept {
  static DeflectorRegistry instance;
  return instance;
}

[[nodiscard]] size_t hash_key(uintptr_t key) noexcept {
  uint64_t x = static_cast<uint64_t>(key);
  x ^= x >> 33U;
  x *= 0xff51afd7ed558ccdULL;
  x ^= x >> 33U;
  return static_cast<size_t>(x);
}

void write_slot_seqlock(DeflectorSlot* s, uintptr_t key, uintptr_t dst) noexcept {
  alloc_detail::ScopedAsyncSignalMask sig_mask(true);
  uint32_t cur_seq = s->seq.load(std::memory_order_relaxed);
  if ((cur_seq & 1U) != 0U) ++cur_seq;
  s->seq.store(cur_seq + 1U, std::memory_order_release);
  std::atomic_thread_fence(std::memory_order_acq_rel);
  if (key != s->return_key.load(std::memory_order_relaxed)) {
    s->target_callable.store(0U, std::memory_order_release);
    s->return_key.store(key, std::memory_order_release);
  }
  s->target_callable.store(dst, std::memory_order_release);
  s->seq.store(cur_seq + 2U, std::memory_order_release);
}

void execute_cave_bypass_sync(const PendingCaveBypassSync& sync) noexcept {
  if (sync.addr == nullptr) return;
  DeflectorRegistry& reg = registry();
  arena::LockGuard<arena::InternalMutex> sync_lock(reg.bypass_sync_mutex);
  bool desired = sync.bypassed;
  bool still_present = false;
  {
    arena::LockGuard<arena::InternalMutex> reg_lock(reg.mutex);
    const uintptr_t want = reinterpret_cast<uintptr_t>(sync.addr);
    for (const CaveSegment* seg = &reg.inline_caves; seg != nullptr; seg = seg->next) {
      for (size_t i = 0U; i != CaveSegment::kCap; ++i) {
        const DeflectorCave& c = seg->caves[i];
        if (c.id != 0U && c.addr == want && c.pool_gen == sync.gen) {
          desired = (c.ref_count != 0U && c.bypassed_refs == c.ref_count);
          still_present = true;
          break;
        }
      }
      if (still_present) break;
    }
  }
  if (!still_present) return;
  if (sync.is_mini) {
    mini_island_pool().set_slot_bypassed_expected(sync.addr, sync.pooled, sync.gen, desired);
  } else {
    island_pool().set_slot_bypassed_expected(sync.addr, sync.pooled, sync.gen, desired);
  }
}

void unmark_chunk_bypass_if_empty_locked(DeflectorRegistry& reg, DeflectorChunk* chunk) noexcept {
  if (chunk == nullptr || chunk == &reg.inline_chunk) return;
  for (size_t k = 0U; k != DeflectorChunk::kCap; ++k) {
    if (chunk->slots[k].bypassed) return;
  }
  arena::unmark_bypassed_pinned(chunk);
}

void unmark_cave_seg_bypass_if_empty_locked(DeflectorRegistry& reg, CaveSegment* seg) noexcept {
  if (seg == nullptr || seg == &reg.inline_caves) return;
  for (size_t k = 0U; k != CaveSegment::kCap; ++k) {
    if (seg->caves[k].bypassed_refs != 0U) return;
  }
  arena::unmark_bypassed_pinned(seg);
}

[[nodiscard]] bool adjust_cave_bypass_ref_locked(DeflectorRegistry& reg, uint32_t cave_id, bool add,
                                                 PendingCaveBypassSync* out_sync) noexcept {
  if (out_sync != nullptr) *out_sync = {};
  if (cave_id == 0U) return false;
  for (CaveSegment* seg = &reg.inline_caves; seg != nullptr; seg = seg->next) {
    for (size_t i = 0U; i != CaveSegment::kCap; ++i) {
      DeflectorCave& c = seg->caves[i];
      if (c.id != cave_id) continue;
      if (add) {
        if (c.bypassed_refs < c.ref_count) ++c.bypassed_refs;
        if (seg != &reg.inline_caves) arena::mark_bypassed_pinned(seg);
      } else if (c.bypassed_refs != 0U) {
        --c.bypassed_refs;
        if (c.bypassed_refs == 0U) unmark_cave_seg_bypass_if_empty_locked(reg, seg);
      }
      if (out_sync != nullptr && c.addr != 0U) {
        out_sync->addr = reinterpret_cast<void*>(c.addr);
        out_sync->gen = c.pool_gen;
        out_sync->pooled = c.pooled;
        out_sync->is_mini = c.is_mini;
        out_sync->bypassed = (c.ref_count != 0U && c.bypassed_refs == c.ref_count);
        return true;
      }
      return false;
    }
  }
  return false;
}

void execute_cave_release(const PendingCaveRelease& rel) noexcept {
  if (rel.addr == nullptr) return;
  if (rel.immediate) {
    if (rel.is_mini) {
      mini_island_pool().release_slot_expected(rel.addr, rel.pooled, rel.gen);
    } else {
      island_pool().release_slot_expected(rel.addr, rel.pooled, rel.gen);
    }
  } else {
    if (rel.is_mini) {
      mini_island_pool().retire_published_slot_expected(rel.addr, rel.pooled, rel.gen, false);
    } else {
      island_pool().retire_published_slot_expected(rel.addr, rel.pooled, rel.gen, false);
    }
  }
}

void prune_empty_cave_segments_locked(DeflectorRegistry& reg) noexcept {
  CaveSegment* prev = &reg.inline_caves;
  CaveSegment* cur = reg.inline_caves.next;
  while (cur != nullptr) {
    bool any_used = false;
    for (size_t i = 0U; i != CaveSegment::kCap; ++i) {
      if (cur->caves[i].id != 0U) {
        any_used = true;
        break;
      }
    }
    CaveSegment* next = cur->next;
    if (!any_used) {
      prev->next = next;
      arena::free_obj(cur);
    } else {
      prev = cur;
    }
    cur = next;
  }
}

[[nodiscard]] bool release_cave_ref_locked(DeflectorRegistry& reg, uint32_t cave_id, bool immediate,
                                           PendingCaveRelease* out_rel,
                                           PendingCaveBypassSync* out_byp_sync = nullptr,
                                           bool* have_byp_sync_out = nullptr) noexcept {
  if (out_rel != nullptr) *out_rel = {};
  if (have_byp_sync_out != nullptr) *have_byp_sync_out = false;
  if (cave_id == 0U) return false;
  for (CaveSegment* seg = &reg.inline_caves; seg != nullptr; seg = seg->next) {
    for (size_t i = 0U; i != CaveSegment::kCap; ++i) {
      DeflectorCave& c = seg->caves[i];
      if (c.id != cave_id) continue;
      if (c.ref_count > 1U) {
        --c.ref_count;
        if (!immediate) {
          const uint64_t defer_until =
              alloc_detail::ready_ns_after(alloc_detail::current_reclaim_grace_ns());
          if (defer_until > c.min_free_ns) c.min_free_ns = defer_until;
        }
        if (out_byp_sync != nullptr && c.addr != 0U && c.bypassed_refs == c.ref_count) {
          *out_byp_sync = {reinterpret_cast<void*>(c.addr), c.pool_gen, c.pooled, c.is_mini, true};
          if (have_byp_sync_out != nullptr) *have_byp_sync_out = true;
        }
        return false;
      }
      const bool must_defer = c.min_free_ns != 0ULL && alloc_detail::monotonic_ns() < c.min_free_ns;
      if (out_rel != nullptr) {
        out_rel->addr = reinterpret_cast<void*>(c.addr);
        out_rel->gen = c.pool_gen;
        out_rel->pooled = c.pooled;
        out_rel->is_mini = c.is_mini;
        out_rel->immediate = immediate && !must_defer;
      }
      c = DeflectorCave{};
      unmark_cave_seg_bypass_if_empty_locked(reg, seg);
      if (reg.active_caves != 0U) --reg.active_caves;
      prune_empty_cave_segments_locked(reg);
      return out_rel != nullptr && out_rel->addr != nullptr;
    }
  }
  return false;
}

void maybe_reset_empty_chunks_locked(DeflectorRegistry& reg, bool allow_free_chunks) noexcept {
  if (reg.active_routes != 0U || reg.retired_routes != 0U) return;
  reg.has_entries.store(0U, std::memory_order_release);
  if (allow_free_chunks && (reg.active_caves == 0U || single_threaded_process())) {
    DeflectorChunk* extra = reg.inline_chunk.next.exchange(nullptr, std::memory_order_acq_rel);
    for (size_t i = 0U; i != DeflectorChunk::kCap; ++i) {
      DeflectorSlot& s = reg.inline_chunk.slots[i];
      if (s.return_key.load(std::memory_order_relaxed) != 0U) {
        write_slot_seqlock(&s, 0U, 0U);
        s.route_gen = 0ULL;
        s.cave_id = 0U;
        s.retired = false;
        s.ready_ns = 0ULL;
      }
    }
    while (extra != nullptr) {
      DeflectorChunk* next = extra->next.load(std::memory_order_relaxed);
      arena::free_obj(extra);
      extra = next;
    }
    return;
  }
  for (DeflectorChunk* chunk = &reg.inline_chunk; chunk != nullptr;
       chunk = chunk->next.load(std::memory_order_relaxed)) {
    for (size_t i = 0U; i != DeflectorChunk::kCap; ++i) {
      DeflectorSlot& s = chunk->slots[i];
      if (s.return_key.load(std::memory_order_relaxed) != 0U) {
        write_slot_seqlock(&s, 0U, 0U);
        s.route_gen = 0ULL;
        s.cave_id = 0U;
        s.retired = false;
        s.ready_ns = 0ULL;
      }
    }
  }
}

void drain_expired_locked(DeflectorRegistry& reg, bool force, bool allow_free_chunks,
                          PendingCaveRelease* out_batch, size_t batch_cap, size_t* out_count,
                          bool* out_more, PendingCaveBypassSync* out_byp_batch = nullptr,
                          size_t byp_cap = 0U, size_t* out_byp_count = nullptr) noexcept {
  *out_count = 0U;
  *out_more = false;
  if (out_byp_count != nullptr) *out_byp_count = 0U;
  if (reg.retired_routes == 0U) {
    maybe_reset_empty_chunks_locked(reg, allow_free_chunks);
    return;
  }
  const uint64_t now = force ? UINT64_MAX : alloc_detail::monotonic_ns();
  for (DeflectorChunk* chunk = &reg.inline_chunk; chunk != nullptr;
       chunk = chunk->next.load(std::memory_order_relaxed)) {
    for (size_t i = 0U; i != DeflectorChunk::kCap; ++i) {
      DeflectorSlot& s = chunk->slots[i];
      if (!s.retired) continue;
      if (!force && (s.ready_ns == UINT64_MAX || now < s.ready_ns)) continue;
      if (*out_count >= batch_cap ||
          (out_byp_batch != nullptr && out_byp_count != nullptr && *out_byp_count >= byp_cap)) {
        *out_more = true;
        return;
      }
      const uint32_t cid = s.cave_id;
      s.route_gen = 0ULL;
      s.cave_id = 0U;
      s.retired = false;
      s.ready_ns = 0ULL;
      write_slot_seqlock(&s, kTombstoneKey, 0U);
      if (reg.retired_routes != 0U) --reg.retired_routes;
      PendingCaveRelease rel{};
      PendingCaveBypassSync byp{};
      bool have_byp = false;
      if (release_cave_ref_locked(reg, cid, true, &rel, &byp, &have_byp)) {
        out_batch[(*out_count)++] = rel;
      } else if (have_byp && out_byp_batch != nullptr && out_byp_count != nullptr) {
        out_byp_batch[(*out_byp_count)++] = byp;
      }
    }
  }
  maybe_reset_empty_chunks_locked(reg, allow_free_chunks);
}

}  // namespace
}  // namespace detail

void sanitize_after_fork_child() noexcept {
  detail::DeflectorRegistry& reg = detail::registry();
  reg.mutex.reset_after_fork();
  reg.bypass_sync_mutex.reset_after_fork();
  for (detail::DeflectorChunk* chunk = &reg.inline_chunk; chunk != nullptr;
       chunk = chunk->next.load(std::memory_order_relaxed)) {
    for (size_t i = 0U; i != detail::DeflectorChunk::kCap; ++i) {
      detail::DeflectorSlot& s = chunk->slots[i];
      const uint32_t seq = s.seq.load(std::memory_order_relaxed);
      if ((seq & 1U) != 0U) {
        if (s.return_key.load(std::memory_order_relaxed) == 0U ||
            s.target_callable.load(std::memory_order_relaxed) == 0U) {
          s.target_callable.store(0U, std::memory_order_relaxed);
          s.return_key.store(detail::kTombstoneKey, std::memory_order_relaxed);
        }
        s.seq.store(seq + 1U, std::memory_order_release);
      }
    }
  }
}

uintptr_t lookup_route_exact(uintptr_t return_key) noexcept {
  if (return_key <= detail::kTombstoneKey) return 0U;
  detail::DeflectorRegistry& reg = detail::registry();
  if (reg.has_entries.load(std::memory_order_acquire) == 0U) return 0U;

  const size_t base = detail::hash_key(return_key);
  for (detail::DeflectorChunk* chunk = &reg.inline_chunk; chunk != nullptr;
       chunk = chunk->next.load(std::memory_order_acquire)) {
    for (size_t step = 0U; step != detail::DeflectorChunk::kCap; ++step) {
      detail::DeflectorSlot& slot =
          chunk->slots[(base + step) & (detail::DeflectorChunk::kCap - 1U)];
      uintptr_t key = 0U;
      uintptr_t dst = 0U;
      bool clean = false;
      for (unsigned tries = 0U; tries != 4096U; ++tries) {
        const uint32_t s1 = slot.seq.load(std::memory_order_acquire);
        if ((s1 & 1U) != 0U) {
          if ((tries & 15U) == 15U) raw_sys::sys_sched_yield();
          continue;
        }
        key = slot.return_key.load(std::memory_order_relaxed);
        dst = slot.target_callable.load(std::memory_order_relaxed);
        std::atomic_thread_fence(std::memory_order_acquire);
        if (slot.seq.load(std::memory_order_relaxed) == s1) {
          clean = true;
          break;
        }
        if ((tries & 15U) == 15U) raw_sys::sys_sched_yield();
      }
      if (!clean) continue;
      if (key == 0U) break;
      if (key == return_key && dst != 0U) return dst;
    }
  }
  return 0U;
}

uintptr_t lookup_or_fallback(uintptr_t return_key) noexcept {
  const uintptr_t hit = lookup_route_exact(return_key);
  if (hit != 0U) return hit;
  if (return_key <= 6U) return 0U;
  return ((return_key & ~uintptr_t{1}) - 6U) | uintptr_t{1};
}

bool register_route(uintptr_t return_key, uintptr_t target_callable, uint32_t cave_id,
                    uint64_t* gen_out) noexcept {
  if (gen_out != nullptr) *gen_out = 0ULL;
  if (return_key <= detail::kTombstoneKey || target_callable == 0U) return false;
  detail::PendingCaveRelease stale_rel{};
  bool have_stale_rel = false;
  detail::PendingCaveRelease extra_stale_rel{};
  bool have_extra_stale_rel = false;
  detail::PendingCaveBypassSync byp_syncs[3]{};
  size_t byp_sync_count = 0U;
  auto push_byp_sync = [&](const detail::PendingCaveBypassSync& s) noexcept {
    if (s.addr == nullptr) return;
    for (size_t i = 0U; i != byp_sync_count; ++i) {
      if (byp_syncs[i].addr == s.addr) {
        byp_syncs[i] = s;
        return;
      }
    }
    if (byp_sync_count < 3U) byp_syncs[byp_sync_count++] = s;
  };
  auto drop_byp_sync = [&](void* addr) noexcept {
    if (addr == nullptr) return;
    size_t w = 0U;
    for (size_t i = 0U; i != byp_sync_count; ++i) {
      if (byp_syncs[i].addr != addr) byp_syncs[w++] = byp_syncs[i];
    }
    byp_sync_count = w;
  };
  bool ok = false;
  uint64_t assigned_gen = 0ULL;
  {
    detail::DeflectorRegistry& reg = detail::registry();
    arena::LockGuard<arena::InternalMutex> lock(reg.mutex);
    const uint64_t now = alloc_detail::monotonic_ns();
    const size_t base = detail::hash_key(return_key);
    detail::DeflectorSlot* first_free = nullptr;
    detail::DeflectorChunk* tail = &reg.inline_chunk;
    bool found_existing = false;
    auto next_gen = [&]() noexcept -> uint64_t {
      uint64_t g = ++reg.last_route_gen;
      if (g == 0ULL) g = ++reg.last_route_gen;
      return g;
    };

    for (detail::DeflectorChunk* chunk = &reg.inline_chunk; chunk != nullptr;
         chunk = chunk->next.load(std::memory_order_relaxed)) {
      tail = chunk;
      for (size_t step = 0U; step != detail::DeflectorChunk::kCap; ++step) {
        detail::DeflectorSlot& slot =
            chunk->slots[(base + step) & (detail::DeflectorChunk::kCap - 1U)];
        const uintptr_t cur = slot.return_key.load(std::memory_order_relaxed);
        if (cur == return_key) {
          if (slot.retired) {
            const uint32_t old_cid = slot.cave_id;
            const bool expired = (slot.ready_ns != UINT64_MAX && now >= slot.ready_ns);
            slot.retired = false;
            slot.bypassed = false;
            slot.prev_bypassed_saved = false;
            slot.ready_ns = 0ULL;
            if (reg.retired_routes != 0U) --reg.retired_routes;
            ++reg.active_routes;
            detail::PendingCaveBypassSync stale_byp{};
            bool have_stale_byp = false;
            have_stale_rel = detail::release_cave_ref_locked(reg, old_cid, expired, &stale_rel,
                                                             &stale_byp, &have_stale_byp);
            if (have_stale_byp) push_byp_sync(stale_byp);
          } else if (slot.target_callable.load(std::memory_order_relaxed) != 0U) {
            const uint32_t old_cid = slot.cave_id;
            if (slot.bypassed) {
              if (slot.prev_bypassed_saved && slot.prev_bypassed_cave_id != 0U) {
                detail::PendingCaveRelease drop_rel{};
                detail::PendingCaveBypassSync drop_byp{};
                bool have_drop_byp = false;
                if (detail::release_cave_ref_locked(reg, slot.prev_bypassed_cave_id, false,
                                                    &drop_rel, &drop_byp, &have_drop_byp)) {
                  if (!have_stale_rel) {
                    stale_rel = drop_rel;
                    have_stale_rel = true;
                  } else {
                    extra_stale_rel = drop_rel;
                    have_extra_stale_rel = true;
                  }
                  drop_byp_sync(drop_rel.addr);
                } else if (have_drop_byp) {
                  push_byp_sync(drop_byp);
                }
              }
              slot.prev_bypassed_saved = true;
              slot.prev_bypassed_target = slot.target_callable.load(std::memory_order_relaxed);
              slot.prev_bypassed_gen = slot.route_gen;
              slot.prev_bypassed_cave_id = old_cid;
              slot.bypassed = false;
              detail::unmark_chunk_bypass_if_empty_locked(reg, chunk);
              if (reg.bypassed_routes != 0U) --reg.bypassed_routes;
              detail::PendingCaveBypassSync old_byp{};
              if (detail::adjust_cave_bypass_ref_locked(reg, old_cid, false, &old_byp)) {
                push_byp_sync(old_byp);
              }
            } else {
              if (slot.prev_bypassed_saved && slot.prev_bypassed_cave_id != 0U) {
                const uint32_t prev_cid = slot.prev_bypassed_cave_id;
                slot.prev_bypassed_saved = false;
                slot.prev_bypassed_target = 0U;
                slot.prev_bypassed_gen = 0ULL;
                slot.prev_bypassed_cave_id = 0U;
                detail::PendingCaveRelease prev_rel{};
                detail::PendingCaveBypassSync prev_byp{};
                bool have_prev_byp = false;
                if (detail::release_cave_ref_locked(reg, prev_cid, false, &prev_rel, &prev_byp,
                                                    &have_prev_byp)) {
                  stale_rel = prev_rel;
                  have_stale_rel = true;
                  drop_byp_sync(prev_rel.addr);
                } else if (have_prev_byp) {
                  push_byp_sync(prev_byp);
                }
              } else {
                slot.prev_bypassed_saved = false;
              }
              detail::PendingCaveRelease cur_rel{};
              detail::PendingCaveBypassSync cur_byp{};
              bool have_cur_byp = false;
              if (detail::release_cave_ref_locked(reg, old_cid, false, &cur_rel, &cur_byp,
                                                  &have_cur_byp)) {
                if (!have_stale_rel) {
                  stale_rel = cur_rel;
                  have_stale_rel = true;
                } else {
                  extra_stale_rel = cur_rel;
                  have_extra_stale_rel = true;
                }
                drop_byp_sync(cur_rel.addr);
              } else if (have_cur_byp) {
                push_byp_sync(cur_byp);
              }
            }
          } else {
            slot.bypassed = false;
            slot.prev_bypassed_saved = false;
            ++reg.active_routes;
          }
          assigned_gen = next_gen();
          slot.route_gen = assigned_gen;
          slot.cave_id = cave_id;
          detail::write_slot_seqlock(&slot, return_key, target_callable);
          reg.has_entries.store(1U, std::memory_order_release);
          found_existing = true;
          ok = true;
          break;
        }
        if (cur == 0U) {
          if (first_free == nullptr) first_free = &slot;
          break;
        }
        if (first_free == nullptr &&
            ((cur == detail::kTombstoneKey && !slot.retired) ||
             (slot.retired && slot.ready_ns != UINT64_MAX && now >= slot.ready_ns))) {
          first_free = &slot;
        }
      }
      if (found_existing) break;
    }

    if (!found_existing) {
      if (first_free == nullptr) {
        auto* next_chunk = arena::alloc_obj<detail::DeflectorChunk>();
        if (next_chunk != nullptr) {
          first_free = &next_chunk->slots[base & (detail::DeflectorChunk::kCap - 1U)];
          assigned_gen = next_gen();
          first_free->route_gen = assigned_gen;
          first_free->cave_id = cave_id;
          first_free->retired = false;
          first_free->ready_ns = 0ULL;
          detail::write_slot_seqlock(first_free, return_key, target_callable);
          tail->next.store(next_chunk, std::memory_order_release);
          ++reg.active_routes;
          reg.has_entries.store(1U, std::memory_order_release);
          ok = true;
        }
      } else {
        if (first_free->retired) {
          const uint32_t old_cid = first_free->cave_id;
          first_free->retired = false;
          first_free->ready_ns = 0ULL;
          if (reg.retired_routes != 0U) --reg.retired_routes;
          detail::PendingCaveBypassSync ret_byp{};
          bool have_ret_byp = false;
          have_stale_rel = detail::release_cave_ref_locked(reg, old_cid, true, &stale_rel, &ret_byp,
                                                           &have_ret_byp);
          if (have_stale_rel) {
            drop_byp_sync(stale_rel.addr);
          } else if (have_ret_byp) {
            push_byp_sync(ret_byp);
          }
        }
        assigned_gen = next_gen();
        first_free->route_gen = assigned_gen;
        first_free->cave_id = cave_id;
        first_free->bypassed = false;
        detail::write_slot_seqlock(first_free, return_key, target_callable);
        ++reg.active_routes;
        reg.has_entries.store(1U, std::memory_order_release);
        ok = true;
      }
    }
  }
  for (size_t i = 0U; i != byp_sync_count; ++i) {
    detail::execute_cave_bypass_sync(byp_syncs[i]);
  }
  if (have_stale_rel) detail::execute_cave_release(stale_rel);
  if (have_extra_stale_rel) detail::execute_cave_release(extra_stale_rel);
  if (ok && gen_out != nullptr) *gen_out = assigned_gen;
  return ok;
}

void mark_route_bypassed(uintptr_t return_key, uint64_t expected_gen, bool bypassed) noexcept {
  if (return_key <= detail::kTombstoneKey) return;
  detail::PendingCaveBypassSync byp_syncs[2]{};
  size_t byp_sync_count = 0U;
  auto push_byp_sync = [&](const detail::PendingCaveBypassSync& s) noexcept {
    if (s.addr == nullptr) return;
    for (size_t i = 0U; i != byp_sync_count; ++i) {
      if (byp_syncs[i].addr == s.addr) {
        byp_syncs[i] = s;
        return;
      }
    }
    if (byp_sync_count < 2U) byp_syncs[byp_sync_count++] = s;
  };
  detail::PendingCaveRelease prev_byp_rel{};
  bool have_prev_byp_rel = false;
  {
    detail::DeflectorRegistry& reg = detail::registry();
    arena::LockGuard<arena::InternalMutex> lock(reg.mutex);
    const size_t base = detail::hash_key(return_key);
    for (detail::DeflectorChunk* chunk = &reg.inline_chunk; chunk != nullptr;
         chunk = chunk->next.load(std::memory_order_relaxed)) {
      for (size_t step = 0U; step != detail::DeflectorChunk::kCap; ++step) {
        detail::DeflectorSlot& slot =
            chunk->slots[(base + step) & (detail::DeflectorChunk::kCap - 1U)];
        const uintptr_t cur = slot.return_key.load(std::memory_order_relaxed);
        if (cur == 0U) break;
        if (cur == return_key && !slot.retired &&
            slot.target_callable.load(std::memory_order_relaxed) != 0U) {
          if (expected_gen != 0ULL && slot.route_gen != expected_gen) {
            chunk = nullptr;
            break;
          }
          if (bypassed) {
            if (slot.prev_bypassed_saved) {
              const uint32_t old_byp_cid = slot.prev_bypassed_cave_id;
              slot.prev_bypassed_saved = false;
              slot.prev_bypassed_target = 0U;
              slot.prev_bypassed_gen = 0ULL;
              slot.prev_bypassed_cave_id = 0U;
              detail::PendingCaveBypassSync old_byp{};
              bool have_old_byp = false;
              have_prev_byp_rel = detail::release_cave_ref_locked(
                  reg, old_byp_cid, false, &prev_byp_rel, &old_byp, &have_old_byp);
              if (!have_prev_byp_rel && have_old_byp) push_byp_sync(old_byp);
            }
            if (!slot.bypassed) {
              slot.bypassed = true;
              ++reg.bypassed_routes;
              if (chunk != &reg.inline_chunk) arena::mark_bypassed_pinned(chunk);
              detail::PendingCaveBypassSync cur_byp{};
              if (detail::adjust_cave_bypass_ref_locked(reg, slot.cave_id, true, &cur_byp)) {
                push_byp_sync(cur_byp);
              }
            }
          } else if (slot.bypassed) {
            slot.bypassed = false;
            if (reg.bypassed_routes != 0U) --reg.bypassed_routes;
            if (chunk != &reg.inline_chunk) {
              bool any_byp = false;
              for (size_t k = 0U; k != detail::DeflectorChunk::kCap; ++k) {
                if (chunk->slots[k].bypassed) {
                  any_byp = true;
                  break;
                }
              }
              if (!any_byp) arena::unmark_bypassed_pinned(chunk);
            }
            detail::PendingCaveBypassSync cur_byp{};
            if (detail::adjust_cave_bypass_ref_locked(reg, slot.cave_id, false, &cur_byp)) {
              push_byp_sync(cur_byp);
            }
          }
          chunk = nullptr;
          break;
        }
      }
      if (chunk == nullptr) break;
    }
  }
  for (size_t i = 0U; i != byp_sync_count; ++i) {
    detail::execute_cave_bypass_sync(byp_syncs[i]);
  }
  if (have_prev_byp_rel) detail::execute_cave_release(prev_byp_rel);
}

void commit_route(uintptr_t return_key, uint64_t expected_gen) noexcept {
  if (return_key <= detail::kTombstoneKey) return;
  detail::PendingCaveRelease old_byp_rel{};
  bool have_old_byp_rel = false;
  detail::PendingCaveBypassSync byp_sync{};
  bool have_byp_sync = false;
  {
    detail::DeflectorRegistry& reg = detail::registry();
    arena::LockGuard<arena::InternalMutex> lock(reg.mutex);
    const size_t base = detail::hash_key(return_key);
    for (detail::DeflectorChunk* chunk = &reg.inline_chunk; chunk != nullptr;
         chunk = chunk->next.load(std::memory_order_relaxed)) {
      for (size_t step = 0U; step != detail::DeflectorChunk::kCap; ++step) {
        detail::DeflectorSlot& slot =
            chunk->slots[(base + step) & (detail::DeflectorChunk::kCap - 1U)];
        const uintptr_t cur = slot.return_key.load(std::memory_order_relaxed);
        if (cur == 0U) break;
        if (cur == return_key && !slot.retired) {
          if (expected_gen != 0ULL && slot.route_gen != expected_gen) return;
          if (slot.prev_bypassed_saved) {
            const uint32_t old_byp_cid = slot.prev_bypassed_cave_id;
            slot.prev_bypassed_saved = false;
            slot.prev_bypassed_target = 0U;
            slot.prev_bypassed_gen = 0ULL;
            slot.prev_bypassed_cave_id = 0U;
            if (old_byp_cid != 0U) {
              have_old_byp_rel = detail::release_cave_ref_locked(
                  reg, old_byp_cid, false, &old_byp_rel, &byp_sync, &have_byp_sync);
            }
          }
          chunk = nullptr;
          break;
        }
      }
      if (chunk == nullptr) break;
    }
  }
  if (have_byp_sync) detail::execute_cave_bypass_sync(byp_sync);
  if (have_old_byp_rel) detail::execute_cave_release(old_byp_rel);
}

uintptr_t set_route_target(uintptr_t return_key, uintptr_t new_target,
                           uint64_t expected_gen) noexcept {
  if (return_key <= detail::kTombstoneKey || new_target == 0U) return 0U;
  detail::DeflectorRegistry& reg = detail::registry();
  arena::LockGuard<arena::InternalMutex> lock(reg.mutex);
  const size_t base = detail::hash_key(return_key);
  for (detail::DeflectorChunk* chunk = &reg.inline_chunk; chunk != nullptr;
       chunk = chunk->next.load(std::memory_order_relaxed)) {
    for (size_t step = 0U; step != detail::DeflectorChunk::kCap; ++step) {
      detail::DeflectorSlot& slot =
          chunk->slots[(base + step) & (detail::DeflectorChunk::kCap - 1U)];
      const uintptr_t cur = slot.return_key.load(std::memory_order_relaxed);
      if (cur == 0U) break;
      if (cur == return_key && !slot.retired) {
        if (expected_gen != 0ULL && slot.route_gen != expected_gen) return 0U;
        const uintptr_t prev = slot.target_callable.load(std::memory_order_relaxed);
        detail::write_slot_seqlock(&slot, return_key, new_target);
        return prev;
      }
    }
  }
  return 0U;
}

void release_route_immediate(uintptr_t return_key, uint64_t expected_gen, bool allow_free_chunks,
                             bool restore_prev_bypassed) noexcept {
  if (return_key <= detail::kTombstoneKey) return;
  detail::PendingCaveRelease rel{};
  bool have_rel = false;
  detail::PendingCaveRelease extra_rel{};
  bool have_extra_rel = false;
  detail::PendingCaveBypassSync byp_syncs[2]{};
  size_t byp_sync_count = 0U;
  auto push_byp_sync = [&](const detail::PendingCaveBypassSync& s) noexcept {
    if (s.addr == nullptr) return;
    for (size_t i = 0U; i != byp_sync_count; ++i) {
      if (byp_syncs[i].addr == s.addr) {
        byp_syncs[i] = s;
        return;
      }
    }
    if (byp_sync_count < 2U) byp_syncs[byp_sync_count++] = s;
  };
  auto drop_byp_sync = [&](void* addr) noexcept {
    if (addr == nullptr) return;
    size_t w = 0U;
    for (size_t i = 0U; i != byp_sync_count; ++i) {
      if (byp_syncs[i].addr != addr) byp_syncs[w++] = byp_syncs[i];
    }
    byp_sync_count = w;
  };
  {
    detail::DeflectorRegistry& reg = detail::registry();
    arena::LockGuard<arena::InternalMutex> lock(reg.mutex);
    const size_t base = detail::hash_key(return_key);
    for (detail::DeflectorChunk* chunk = &reg.inline_chunk; chunk != nullptr;
         chunk = chunk->next.load(std::memory_order_relaxed)) {
      for (size_t step = 0U; step != detail::DeflectorChunk::kCap; ++step) {
        detail::DeflectorSlot& slot =
            chunk->slots[(base + step) & (detail::DeflectorChunk::kCap - 1U)];
        const uintptr_t cur = slot.return_key.load(std::memory_order_relaxed);
        if (cur == 0U) break;
        if (cur == return_key) {
          if (expected_gen != 0ULL && slot.route_gen != expected_gen) {
            chunk = nullptr;
            break;
          }
          const uint32_t cid = slot.cave_id;
          if (slot.prev_bypassed_saved && !slot.retired && restore_prev_bypassed) {
            const uintptr_t old_target = slot.prev_bypassed_target;
            const uint64_t old_gen = slot.prev_bypassed_gen;
            const uint32_t old_cid = slot.prev_bypassed_cave_id;
            slot.prev_bypassed_saved = false;
            slot.prev_bypassed_target = 0U;
            slot.prev_bypassed_gen = 0ULL;
            slot.prev_bypassed_cave_id = 0U;
            slot.route_gen = old_gen;
            slot.cave_id = old_cid;
            slot.bypassed = true;
            ++reg.bypassed_routes;
            if (chunk != &reg.inline_chunk) arena::mark_bypassed_pinned(chunk);
            detail::write_slot_seqlock(&slot, return_key, old_target);
            detail::PendingCaveBypassSync rel_byp_sync{};
            bool have_rel_byp_sync = false;
            have_rel = detail::release_cave_ref_locked(reg, cid, true, &rel, &rel_byp_sync,
                                                       &have_rel_byp_sync);
            if (!have_rel && have_rel_byp_sync) push_byp_sync(rel_byp_sync);
            detail::PendingCaveBypassSync old_byp_sync{};
            if (detail::adjust_cave_bypass_ref_locked(reg, old_cid, true, &old_byp_sync)) {
              push_byp_sync(old_byp_sync);
            }
            if (have_rel) drop_byp_sync(rel.addr);
            chunk = nullptr;
            break;
          }
          if (slot.prev_bypassed_saved) {
            const uint32_t old_byp_cid = slot.prev_bypassed_cave_id;
            slot.prev_bypassed_saved = false;
            slot.prev_bypassed_target = 0U;
            slot.prev_bypassed_gen = 0ULL;
            slot.prev_bypassed_cave_id = 0U;
            detail::PendingCaveBypassSync extra_byp_sync{};
            bool have_extra_byp_sync = false;
            have_extra_rel = detail::release_cave_ref_locked(reg, old_byp_cid, false, &extra_rel,
                                                             &extra_byp_sync, &have_extra_byp_sync);
            if (have_extra_rel) {
              drop_byp_sync(extra_rel.addr);
            } else if (have_extra_byp_sync) {
              push_byp_sync(extra_byp_sync);
            }
          }
          if (slot.retired) {
            if (reg.retired_routes != 0U) --reg.retired_routes;
          } else if (slot.target_callable.load(std::memory_order_relaxed) != 0U) {
            if (reg.active_routes != 0U) --reg.active_routes;
            if (slot.bypassed) {
              slot.bypassed = false;
              detail::unmark_chunk_bypass_if_empty_locked(reg, chunk);
              if (reg.bypassed_routes != 0U) --reg.bypassed_routes;
              detail::PendingCaveBypassSync cur_byp_sync{};
              if (detail::adjust_cave_bypass_ref_locked(reg, cid, false, &cur_byp_sync)) {
                push_byp_sync(cur_byp_sync);
              }
            }
          }
          slot.route_gen = 0ULL;
          slot.cave_id = 0U;
          slot.retired = false;
          slot.bypassed = false;
          slot.prev_bypassed_saved = false;
          slot.ready_ns = 0ULL;
          detail::write_slot_seqlock(&slot, detail::kTombstoneKey, 0U);
          bool rel_byp = false;
          detail::PendingCaveBypassSync rel_byp_sync{};
          have_rel = detail::release_cave_ref_locked(reg, cid, true, &rel, &rel_byp_sync, &rel_byp);
          if (have_rel) {
            drop_byp_sync(rel.addr);
          } else if (rel_byp) {
            push_byp_sync(rel_byp_sync);
          }
          detail::maybe_reset_empty_chunks_locked(reg, allow_free_chunks);
          chunk = nullptr;
          break;
        }
      }
      if (chunk == nullptr) break;
    }
  }
  for (size_t i = 0U; i != byp_sync_count; ++i) {
    detail::execute_cave_bypass_sync(byp_syncs[i]);
  }
  if (have_rel) detail::execute_cave_release(rel);
  if (have_extra_rel) detail::execute_cave_release(extra_rel);
}

void retire_route(uintptr_t return_key, bool single_thread, uint64_t expected_gen) noexcept {
  if (return_key <= detail::kTombstoneKey) return;
  const uint32_t mode = alloc_detail::current_reclaim_mode();
  if (mode == YUKIIHOOK_C_RECLAIM_NEVER) return;
  if (single_thread && mode == YUKIIHOOK_C_RECLAIM_GRACE_PERIOD) {
    release_route_immediate(return_key, expected_gen, true, false);
    return;
  }
  detail::PendingCaveBypassSync byp_sync{};
  bool have_byp_sync = false;
  detail::PendingCaveRelease stale_byp_rel{};
  bool have_stale_byp_rel = false;
  {
    detail::DeflectorRegistry& reg = detail::registry();
    arena::LockGuard<arena::InternalMutex> lock(reg.mutex);
    const size_t base = detail::hash_key(return_key);
    for (detail::DeflectorChunk* chunk = &reg.inline_chunk; chunk != nullptr;
         chunk = chunk->next.load(std::memory_order_relaxed)) {
      for (size_t step = 0U; step != detail::DeflectorChunk::kCap; ++step) {
        detail::DeflectorSlot& slot =
            chunk->slots[(base + step) & (detail::DeflectorChunk::kCap - 1U)];
        const uintptr_t cur = slot.return_key.load(std::memory_order_relaxed);
        if (cur == 0U) break;
        if (cur == return_key && !slot.retired) {
          if (expected_gen != 0ULL && slot.route_gen != expected_gen) {
            chunk = nullptr;
            break;
          }
          if (slot.target_callable.load(std::memory_order_relaxed) != 0U &&
              reg.active_routes != 0U) {
            --reg.active_routes;
            if (slot.bypassed) {
              slot.bypassed = false;
              detail::unmark_chunk_bypass_if_empty_locked(reg, chunk);
              if (reg.bypassed_routes != 0U) --reg.bypassed_routes;
              have_byp_sync =
                  detail::adjust_cave_bypass_ref_locked(reg, slot.cave_id, false, &byp_sync);
            }
          }
          if (slot.prev_bypassed_saved) {
            const uint32_t old_byp_cid = slot.prev_bypassed_cave_id;
            slot.prev_bypassed_saved = false;
            slot.prev_bypassed_target = 0U;
            slot.prev_bypassed_gen = 0ULL;
            slot.prev_bypassed_cave_id = 0U;
            detail::PendingCaveRelease ignored_rel{};
            detail::PendingCaveBypassSync extra_byp_sync{};
            bool have_extra_byp = false;
            if (detail::release_cave_ref_locked(reg, old_byp_cid, false, &ignored_rel,
                                                &extra_byp_sync, &have_extra_byp)) {
              stale_byp_rel = ignored_rel;
              have_stale_byp_rel = true;
            } else if (!have_byp_sync && have_extra_byp) {
              byp_sync = extra_byp_sync;
              have_byp_sync = true;
            }
          }
          slot.retired = true;
          slot.bypassed = false;
          slot.ready_ns =
              mode == YUKIIHOOK_C_RECLAIM_MANUAL_ONLY
                  ? UINT64_MAX
                  : alloc_detail::ready_ns_after(alloc_detail::current_reclaim_grace_ns());
          ++reg.retired_routes;
          chunk = nullptr;
          break;
        }
      }
      if (chunk == nullptr) break;
    }
  }
  if (have_byp_sync) detail::execute_cave_bypass_sync(byp_sync);
  if (have_stale_byp_rel) detail::execute_cave_release(stale_byp_rel);
}

void release_cave_ref(uint32_t cave_id, bool immediate) noexcept {
  if (cave_id == 0U) return;
  detail::PendingCaveRelease rel{};
  bool have_rel = false;
  detail::PendingCaveBypassSync byp_sync{};
  bool have_byp_sync = false;
  {
    detail::DeflectorRegistry& reg = detail::registry();
    arena::LockGuard<arena::InternalMutex> lock(reg.mutex);
    have_rel = detail::release_cave_ref_locked(reg, cave_id, immediate, &rel);
    if (!have_rel) {
      for (const detail::CaveSegment* seg = &reg.inline_caves; seg != nullptr; seg = seg->next) {
        for (size_t i = 0U; i != detail::CaveSegment::kCap; ++i) {
          const detail::DeflectorCave& c = seg->caves[i];
          if (c.id == cave_id && c.addr != 0U) {
            byp_sync = {reinterpret_cast<void*>(c.addr), c.pool_gen, c.pooled, c.is_mini,
                        (c.ref_count != 0U && c.bypassed_refs == c.ref_count)};
            have_byp_sync = true;
            break;
          }
        }
        if (have_byp_sync) break;
      }
    }
  }
  if (have_byp_sync) detail::execute_cave_bypass_sync(byp_sync);
  if (have_rel) detail::execute_cave_release(rel);
}

void invalidate_range(uintptr_t start, size_t size, uint64_t instance_token) noexcept {
  detail::DeflectorRegistry& reg = detail::registry();
  arena::LockGuard<arena::InternalMutex> lock(reg.mutex);
  const uintptr_t end = size <= UINTPTR_MAX - start ? start + size : UINTPTR_MAX;
  for (detail::CaveSegment* seg = &reg.inline_caves; seg != nullptr; seg = seg->next) {
    for (size_t i = 0U; i != detail::CaveSegment::kCap; ++i) {
      detail::DeflectorCave& c = seg->caves[i];
      if (c.id == 0U || !c.is_borrowed) continue;
      const bool tok_match = instance_token != 0U && c.instance_token == instance_token;
      const bool range_match = size != 0U && c.addr < end && start < c.addr + 8U;
      const bool img_match =
          size != 0U && c.img_lo < c.img_hi && c.img_lo < end && start < c.img_hi;
      if (tok_match || range_match || img_match) {
        c.invalidated = true;
      }
    }
  }
}

void drain_retired(bool force, bool allow_free_chunks) noexcept {
  detail::DeflectorRegistry& reg = detail::registry();
  for (;;) {
    detail::PendingCaveRelease batch[16]{};
    detail::PendingCaveBypassSync byp_batch[16]{};
    size_t bcount = 0U;
    size_t byp_count = 0U;
    bool more = false;
    {
      arena::LockGuard<arena::InternalMutex> lock(reg.mutex);
      detail::drain_expired_locked(reg, force, allow_free_chunks, batch, 16U, &bcount, &more,
                                   byp_batch, 16U, &byp_count);
    }
    for (size_t i = 0U; i != byp_count; ++i) {
      detail::execute_cave_bypass_sync(byp_batch[i]);
    }
    for (size_t i = 0U; i != bcount; ++i) {
      detail::execute_cave_release(batch[i]);
    }
    if (!more) break;
  }
}

bool idle() noexcept {
  drain_retired(false, false);
  detail::DeflectorRegistry& reg = detail::registry();
  arena::LockGuard<arena::InternalMutex> lock(reg.mutex);
  if (reg.active_routes != reg.bypassed_routes || reg.retired_routes != 0U) return false;
  for (const detail::CaveSegment* seg = &reg.inline_caves; seg != nullptr; seg = seg->next) {
    for (size_t i = 0U; i != detail::CaveSegment::kCap; ++i) {
      const detail::DeflectorCave& c = seg->caves[i];
      if (c.id != 0U && c.ref_count != c.bypassed_refs) return false;
    }
  }
  return true;
}

bool has_active_or_bypassed() noexcept {
  detail::DeflectorRegistry& reg = detail::registry();
  arena::LockGuard<arena::InternalMutex> lock(reg.mutex);
  if (reg.active_routes != 0U || reg.bypassed_routes != 0U) return true;
  for (const detail::CaveSegment* seg = &reg.inline_caves; seg != nullptr; seg = seg->next) {
    for (size_t i = 0U; i != detail::CaveSegment::kCap; ++i) {
      if (seg->caves[i].id != 0U && seg->caves[i].bypassed_refs != 0U) return true;
    }
  }
  return false;
}

bool strictly_empty() noexcept {
  detail::DeflectorRegistry& reg = detail::registry();
  arena::LockGuard<arena::InternalMutex> lock(reg.mutex);
  if (reg.active_routes != 0U || reg.bypassed_routes != 0U || reg.retired_routes != 0U ||
      reg.active_caves != 0U || reg.inline_chunk.next.load(std::memory_order_acquire) != nullptr ||
      reg.inline_caves.next != nullptr) {
    return false;
  }
  for (size_t i = 0U; i != detail::CaveSegment::kCap; ++i) {
    if (reg.inline_caves.caves[i].id != 0U) return false;
  }
  return true;
}

uint32_t active_cave_count() noexcept {
  detail::DeflectorRegistry& reg = detail::registry();
  arena::LockGuard<arena::InternalMutex> lock(reg.mutex);
  return reg.active_caves;
}

AcquiredCave acquire_or_alloc_cave(uintptr_t target_address, uintptr_t dispatch_fn_a32,
                                   bool allow_mprotect_reuse, bool allow_elf_gaps,
                                   bool allow_dead_init_caves, bool allow_dl_iterate,
                                   bool* indeterminate_out) noexcept {
  if (indeterminate_out != nullptr) *indeterminate_out = false;
  if ((target_address & 1U) != 0U || dispatch_fn_a32 == 0U || target_address > UINT32_MAX - 6U)
    return {};
  const uint32_t blx_pc = static_cast<uint32_t>(target_address + 2U);

  uint64_t pref_token = 0U;
  bounds_detail::ParsedVma pref_vma{};
  bool have_pref_vma = false;
  if (allow_elf_gaps || allow_dead_init_caves) {
    yukiihook_c_image_view pref_view{};
    if (image_provider_detail::find_by_address(target_address, &pref_view)) {
      pref_token = pref_view.instance_token;
    }
    have_pref_vma = bounds_detail::query_covering_vma(target_address, &pref_vma);
  }

  auto cave_compatible = [&](const detail::DeflectorCave& c) noexcept -> bool {
    if (c.id == 0U || c.invalidated) return false;
    if (!arm32::t32_blx_reachable(blx_pc, static_cast<uint32_t>(c.addr))) return false;
    if (!c.is_borrowed) return true;
    if (c.dead_init_cave ? !allow_dead_init_caves : !allow_elf_gaps) return false;
    if (c.immortal_system) return true;
    if (target_address < c.img_lo || target_address >= c.img_hi) return false;
    const bool tok_ok = c.instance_token != 0U && pref_token == c.instance_token;
    const bool vma_ok = c.instance_token == 0U && c.inode != 0ULL && have_pref_vma &&
                        pref_vma.inode == c.inode && pref_vma.dev_major == c.dev_major &&
                        pref_vma.dev_minor == c.dev_minor;
    return tok_ok || vma_ok;
  };

  detail::DeflectorRegistry& reg = detail::registry();
  for (;;) {
    AcquiredCave cand{};
    uint64_t cand_gen = 0U;
    bool cand_mini = false;
    bool need_verify = false;
    detail::PendingCaveBypassSync unbyp{};
    bool have_unbyp = false;
    {
      arena::LockGuard<arena::InternalMutex> lock(reg.mutex);
      for (detail::CaveSegment* seg = &reg.inline_caves; seg != nullptr; seg = seg->next) {
        for (size_t i = 0U; i != detail::CaveSegment::kCap; ++i) {
          detail::DeflectorCave& c = seg->caves[i];
          if (!cave_compatible(c)) continue;
          const bool was_all_byp = (c.ref_count != 0U && c.bypassed_refs == c.ref_count);
          ++c.ref_count;
          cand = {c.id, c.addr, c.is_borrowed};
          cand_gen = c.pool_gen;
          cand_mini = c.is_mini;
          need_verify = c.is_borrowed;
          if (was_all_byp && c.addr != 0U) {
            unbyp = {reinterpret_cast<void*>(c.addr), c.pool_gen, c.pooled, c.is_mini, false};
            have_unbyp = true;
          }
          break;
        }
        if (cand.cave_id != 0U) break;
      }
    }
    if (have_unbyp) detail::execute_cave_bypass_sync(unbyp);
    if (cand.cave_id == 0U) break;
    if (!need_verify) return cand;

    SlotOriginInfo origin{};
    const bool still_valid =
        cand_mini ? mini_island_pool().query_slot_origin(
                        reinterpret_cast<const void*>(cand.cave_addr), cand_gen, &origin)
                  : island_pool().query_slot_origin(reinterpret_cast<const void*>(cand.cave_addr),
                                                    cand_gen, &origin);
    if (still_valid) return cand;

    detail::PendingCaveRelease stale{};
    bool have_stale = false;
    detail::PendingCaveBypassSync stale_byp{};
    bool have_stale_byp = false;
    {
      arena::LockGuard<arena::InternalMutex> lock(reg.mutex);
      for (detail::CaveSegment* seg = &reg.inline_caves; seg != nullptr; seg = seg->next) {
        for (size_t i = 0U; i != detail::CaveSegment::kCap; ++i) {
          if (seg->caves[i].id == cand.cave_id) {
            seg->caves[i].invalidated = true;
            break;
          }
        }
      }
      have_stale = detail::release_cave_ref_locked(reg, cand.cave_id, true, &stale, &stale_byp,
                                                   &have_stale_byp);
    }
    if (have_stale_byp) detail::execute_cave_bypass_sync(stale_byp);
    if (have_stale) detail::execute_cave_release(stale);
  }

  constexpr uintptr_t kReach = 0x00fffff0U;
  const size_t page_size = raw_sys::page_size();
  const uintptr_t min_addr = target_address > kReach ? target_address - kReach : page_size;
  const uintptr_t max_addr =
      target_address <= UINT32_MAX - kReach ? target_address + kReach : UINT32_MAX;
  auto reach_accept = [&](uintptr_t hint) noexcept -> bool {
    return hint <= UINT32_MAX - 8U && (hint & 3U) == 0U &&
           arm32::t32_blx_reachable(blx_pc, static_cast<uint32_t>(hint));
  };

  uint8_t cave_code[8]{};
  const size_t code_bytes = arm32::emit_entry_island(cave_code, sizeof(cave_code), 0U,
                                                     dispatch_fn_a32 & ~uintptr_t{1}, false);
  if (code_bytes != 8U) return {};

  void* raw_slot = nullptr;
  uint64_t slot_gen = 0U;
  bool slot_pooled = false;
  bool slot_mini = false;

  {
    IslandSlot islot = island_pool().alloc_near(
        min_addr, max_addr, target_address, PROT_READ | PROT_EXEC, reach_accept,
        allow_mprotect_reuse, allow_elf_gaps, allow_dead_init_caves, allow_dl_iterate, 0);
    bool commit_indet = false;
    bool committed = islot && island_pool().commit_slot(islot, cave_code, sizeof(cave_code),
                                                        &commit_indet, PoolCommitMode::kImmediate);
    if (!committed && !commit_indet && islot && !islot.is_fresh_page()) {
      islot.reset();
      islot = island_pool().alloc_near(min_addr, max_addr, target_address, PROT_READ | PROT_EXEC,
                                       reach_accept, false, false, false, false, 0);
      committed = islot && island_pool().commit_slot(islot, cave_code, sizeof(cave_code),
                                                     &commit_indet, PoolCommitMode::kImmediate);
    }
    if (committed) {
      raw_slot = islot.release(&slot_pooled, &slot_gen);
      slot_mini = false;
    } else if (commit_indet) {
      (void)islot.release();
      if (indeterminate_out != nullptr) *indeterminate_out = true;
      return {};
    }
  }

  if (raw_slot == nullptr && (allow_elf_gaps || allow_dead_init_caves)) {
    MiniIslandSlot mslot = mini_island_pool().alloc_near(
        min_addr, max_addr, target_address, PROT_READ | PROT_EXEC, reach_accept,
        allow_mprotect_reuse, allow_elf_gaps, allow_dead_init_caves, allow_dl_iterate, 0);
    if (mslot) {
      bool commit_indet = false;
      if (mini_island_pool().commit_slot(mslot, cave_code, sizeof(cave_code), &commit_indet,
                                         PoolCommitMode::kImmediate)) {
        raw_slot = mslot.release(&slot_pooled, &slot_gen);
        slot_mini = true;
      } else if (commit_indet) {
        (void)mslot.release();
        if (indeterminate_out != nullptr) *indeterminate_out = true;
        return {};
      }
    }
  }

  if (raw_slot == nullptr) return {};

  SlotOriginInfo origin{};
  const bool have_origin = slot_mini
                               ? mini_island_pool().query_slot_origin(raw_slot, slot_gen, &origin)
                               : island_pool().query_slot_origin(raw_slot, slot_gen, &origin);
  if (slot_pooled && !have_origin) {
    if (slot_mini) {
      mini_island_pool().release_slot_expected(raw_slot, slot_pooled, slot_gen);
    } else {
      island_pool().release_slot_expected(raw_slot, slot_pooled, slot_gen);
    }
    return {};
  }
  if (!have_origin) origin = {};

  uint32_t assigned_id = 0U;
  AcquiredCave raced_reuse{};
  detail::PendingCaveBypassSync raced_unbyp{};
  bool have_raced_unbyp = false;
  {
    arena::LockGuard<arena::InternalMutex> lock(reg.mutex);
    for (detail::CaveSegment* seg = &reg.inline_caves; seg != nullptr; seg = seg->next) {
      for (size_t i = 0U; i != detail::CaveSegment::kCap; ++i) {
        detail::DeflectorCave& c = seg->caves[i];
        if (!c.is_borrowed && cave_compatible(c)) {
          const bool was_all_byp = (c.ref_count != 0U && c.bypassed_refs == c.ref_count);
          ++c.ref_count;
          raced_reuse = {c.id, c.addr, false};
          if (was_all_byp && c.addr != 0U) {
            raced_unbyp = {reinterpret_cast<void*>(c.addr), c.pool_gen, c.pooled, c.is_mini, false};
            have_raced_unbyp = true;
          }
          break;
        }
      }
      if (raced_reuse.cave_id != 0U) break;
    }
    if (raced_reuse.cave_id == 0U) {
      detail::DeflectorCave* dst = nullptr;
      for (detail::CaveSegment* seg = &reg.inline_caves; seg != nullptr; seg = seg->next) {
        for (size_t i = 0U; i != detail::CaveSegment::kCap; ++i) {
          if (seg->caves[i].id == 0U) {
            dst = &seg->caves[i];
            break;
          }
        }
        if (dst != nullptr) break;
        if (seg->next == nullptr) {
          auto* extra = arena::alloc_obj<detail::CaveSegment>();
          if (extra != nullptr) {
            seg->next = extra;
            dst = &extra->caves[0];
          }
          break;
        }
      }
      if (dst != nullptr) {
        assigned_id = ++reg.last_cave_id;
        if (assigned_id == 0U) assigned_id = ++reg.last_cave_id;
        dst->id = assigned_id;
        dst->addr = reinterpret_cast<uintptr_t>(raw_slot);
        dst->pool_gen = slot_gen;
        dst->instance_token = origin.instance_token;
        dst->inode = origin.inode;
        dst->dev_major = origin.dev_major;
        dst->dev_minor = origin.dev_minor;
        dst->img_lo = origin.img_lo;
        dst->img_hi = origin.img_hi;
        dst->ref_count = 1U;
        dst->pooled = slot_pooled;
        dst->is_mini = slot_mini;
        dst->is_borrowed = origin.elf_gap;
        dst->immortal_system = origin.immortal_system;
        dst->dead_init_cave = origin.dead_init_cave;
        dst->invalidated = false;
        ++reg.active_caves;
      }
    }
  }

  if (have_raced_unbyp) detail::execute_cave_bypass_sync(raced_unbyp);
  if (raced_reuse.cave_id != 0U) {
    if (slot_mini) {
      mini_island_pool().release_slot_expected(raw_slot, slot_pooled, slot_gen);
    } else {
      island_pool().release_slot_expected(raw_slot, slot_pooled, slot_gen);
    }
    return raced_reuse;
  }
  if (assigned_id == 0U) {
    if (slot_mini) {
      mini_island_pool().release_slot_expected(raw_slot, slot_pooled, slot_gen);
    } else {
      island_pool().release_slot_expected(raw_slot, slot_pooled, slot_gen);
    }
    return {};
  }
  return {assigned_id, reinterpret_cast<uintptr_t>(raw_slot), origin.elf_gap};
}

}  // namespace yukiihook::arm32_deflector

#endif  // defined(__arm__)
