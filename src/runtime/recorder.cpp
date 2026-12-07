// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/recorder.hpp"

#if YUKIIHOOK_ENABLE_RECORDER

#include <sys/mman.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <type_traits>

#include "internal/arena.hpp"
#include "internal/raw_sys.hpp"

namespace yukiihook::recorder {

namespace detail {
namespace {

struct RecordSlot {
  std::atomic<uint64_t> stamp{0ULL};
  std::atomic<uint32_t> write_lock{0U};
  yukiihook_c_flight_record rec{};
};

static_assert(std::is_trivially_destructible_v<RecordSlot>,
              "RecordSlot must remain trivially destructible");

struct DynamicRing {
  size_t capacity = 0U;
  size_t mapped_bytes = 0U;
  RecordSlot slots[1];
};

struct RingView {
  RecordSlot* slots = nullptr;
  size_t capacity = 0U;
};

struct RecorderState {
  arena::InternalMutex config_mutex{};
  RecordSlot default_slots[kDefaultCapacity]{};
  RingView views[2]{};
  std::atomic<uint32_t> active_view_idx{0U};
  std::atomic<uint32_t> view_active_ops[2]{{0U}, {0U}};
  std::atomic<uint64_t> next_seq{0ULL};
  std::atomic<uint64_t> cleared_seq{0ULL};
  DynamicRing* dynamic_ring = nullptr;
  size_t configured_capacity = 0U;
  bool initialized = false;
  bool explicitly_disabled = false;
};

static_assert(std::is_trivially_destructible_v<RecorderState>,
              "RecorderState must remain trivially destructible");

RecorderState& state() noexcept {
  static RecorderState st;
  return st;
}

void volatile_store_record(yukiihook_c_flight_record* dst,
                           const yukiihook_c_flight_record& src) noexcept {
  auto* d = reinterpret_cast<volatile uint8_t*>(dst);
  const auto* s = reinterpret_cast<const uint8_t*>(&src);
  for (size_t i = 0U; i != sizeof(yukiihook_c_flight_record); ++i) {
    d[i] = s[i];
  }
}

void volatile_load_record(yukiihook_c_flight_record* dst,
                          const yukiihook_c_flight_record& src) noexcept {
  auto* d = reinterpret_cast<uint8_t*>(dst);
  const auto* s = reinterpret_cast<const volatile uint8_t*>(&src);
  for (size_t i = 0U; i != sizeof(yukiihook_c_flight_record); ++i) {
    d[i] = s[i];
  }
}

struct PinnedRingView {
  RecorderState& st;
  uint32_t idx = 0U;
  RecordSlot* slots = nullptr;
  size_t capacity = 0U;

  explicit PinnedRingView(RecorderState& s) noexcept : st(s) {
    for (;;) {
      const uint32_t cur = st.active_view_idx.load(std::memory_order_acquire);
      st.view_active_ops[cur].fetch_add(1U, std::memory_order_seq_cst);
      if (st.active_view_idx.load(std::memory_order_seq_cst) == cur) {
        idx = cur;
        if (!st.initialized && st.views[cur].slots == nullptr && st.views[cur].capacity == 0U &&
            !st.explicitly_disabled) {
          capacity = kDefaultCapacity;
          slots = st.default_slots;
        } else {
          capacity = st.views[cur].capacity;
          slots = st.views[cur].slots != nullptr ? st.views[cur].slots : st.default_slots;
        }
        return;
      }
      st.view_active_ops[cur].fetch_sub(1U, std::memory_order_release);
    }
  }

  ~PinnedRingView() { st.view_active_ops[idx].fetch_sub(1U, std::memory_order_release); }
};

void copy_bounded_str(char* dst, size_t cap, const char* src) noexcept {
  if (dst == nullptr || cap == 0U) return;
  if (src == nullptr) {
    dst[0] = '\0';
    return;
  }
  size_t i = 0U;
  while (i + 1U < cap && src[i] != '\0') {
    dst[i] = src[i];
    ++i;
  }
  dst[i] = '\0';
}

size_t append_str(char* buf, size_t pos, size_t cap, const char* s) noexcept {
  if (s == nullptr) return pos;
  while (*s != '\0' && pos < cap) {
    buf[pos++] = *s++;
  }
  return pos;
}

size_t append_u64_dec(char* buf, size_t pos, size_t cap, uint64_t val) noexcept {
  char tmp[24];
  size_t n = 0U;
  do {
    tmp[n++] = static_cast<char>('0' + (val % 10ULL));
    val /= 10ULL;
  } while (val != 0ULL && n < sizeof(tmp));
  while (n != 0U && pos < cap) {
    buf[pos++] = tmp[--n];
  }
  return pos;
}

size_t append_i32_dec(char* buf, size_t pos, size_t cap, int32_t val) noexcept {
  uint64_t mag = 0ULL;
  if (val < 0) {
    if (pos < cap) buf[pos++] = '-';
    mag = static_cast<uint64_t>(-(static_cast<int64_t>(val)));
  } else {
    mag = static_cast<uint64_t>(val);
  }
  return append_u64_dec(buf, pos, cap, mag);
}

size_t append_hex_u64(char* buf, size_t pos, size_t cap, uint64_t val,
                      unsigned min_digits = 1U) noexcept {
  pos = append_str(buf, pos, cap, "0x");
  char tmp[16];
  size_t n = 0U;
  do {
    const unsigned d = static_cast<unsigned>(val & 0xfULL);
    tmp[n++] = static_cast<char>(d < 10U ? ('0' + d) : ('a' + (d - 10U)));
    val >>= 4U;
  } while ((val != 0ULL || n < min_digits) && n < sizeof(tmp));
  while (n != 0U && pos < cap) {
    buf[pos++] = tmp[--n];
  }
  return pos;
}

[[nodiscard]] const char* op_name(uint32_t op) noexcept {
  switch (op) {
    case YUKIIHOOK_C_REC_INSTALL:
      return "INSTALL";
    case YUKIIHOOK_C_REC_UNINSTALL:
      return "UNINSTALL";
    case YUKIIHOOK_C_REC_CHAIN_HOOK:
      return "CHAIN_HOOK";
    case YUKIIHOOK_C_REC_CHAIN_UNHOOK:
      return "CHAIN_UNHOOK";
    case YUKIIHOOK_C_REC_INSTRUMENT:
      return "INSTRUMENT";
    case YUKIIHOOK_C_REC_ATTACH:
      return "ATTACH";
    case YUKIIHOOK_C_REC_DETACH:
      return "DETACH";
    case YUKIIHOOK_C_REC_SYM_INSTALL:
      return "SYM_INSTALL";
    case YUKIIHOOK_C_REC_SYM_UNINSTALL:
      return "SYM_UNINSTALL";
    case YUKIIHOOK_C_REC_TRANSACTION:
      return "TRANSACTION";
    default:
      return "UNKNOWN";
  }
}

}  // namespace
}  // namespace detail

void lock_for_fork_prepare() noexcept { detail::state().config_mutex.lock(); }

bool try_lock_for_fork_prepare_until(uint64_t deadline_ns) noexcept {
  return detail::state().config_mutex.try_lock_until_ns(deadline_ns);
}

void unlock_after_fork_parent() noexcept { detail::state().config_mutex.unlock(); }

void sanitize_after_fork_child() noexcept {
  detail::RecorderState& st = detail::state();
  st.config_mutex.reset_after_fork();
  st.view_active_ops[0].store(0U, std::memory_order_release);
  st.view_active_ops[1].store(0U, std::memory_order_release);
  auto sanitize_slots = [](detail::RecordSlot* slots, size_t cap) noexcept {
    if (slots == nullptr) return;
    for (size_t i = 0U; i != cap; ++i) {
      slots[i].write_lock.store(0U, std::memory_order_relaxed);
      const uint64_t stamp = slots[i].stamp.load(std::memory_order_relaxed);
      if ((stamp & 1ULL) != 0ULL) {
        slots[i].stamp.store(0ULL, std::memory_order_relaxed);
      }
    }
  };
  sanitize_slots(st.default_slots, kDefaultCapacity);
  const uint32_t active_idx = st.active_view_idx.load(std::memory_order_relaxed) & 1U;
  if (st.dynamic_ring != nullptr) {
    sanitize_slots(st.dynamic_ring->slots, st.dynamic_ring->capacity);
    st.views[active_idx] = {st.dynamic_ring->slots, st.dynamic_ring->capacity};
  } else if (st.explicitly_disabled) {
    st.views[active_idx] = {nullptr, 0U};
  } else {
    const size_t cap = (st.configured_capacity > 0U && st.configured_capacity <= kDefaultCapacity)
                           ? st.configured_capacity
                           : kDefaultCapacity;
    st.views[active_idx] = {st.default_slots, cap};
  }
  st.views[active_idx ^ 1U] = {nullptr, 0U};
}

void record_event(uint32_t operation, int32_t error, uint32_t stage, uint32_t selected_path,
                  uint32_t patched_size, uintptr_t target_addr, uintptr_t trampoline_addr,
                  uintptr_t caller_addr, const uint32_t orig_words[2], const char* lib_name,
                  const char* sym_name) noexcept {
  detail::RecorderState& st = detail::state();
  detail::PinnedRingView pinned(st);
  const size_t cap = pinned.capacity;
  if (cap != 0U) {
    detail::RecordSlot* slots = pinned.slots;
    const uint64_t seq = st.next_seq.fetch_add(1ULL, std::memory_order_relaxed) + 1ULL;

    yukiihook_c_flight_record rec;
    memset(&rec, 0, sizeof(rec));
    rec.struct_size = sizeof(rec);
    rec.operation = operation;
    rec.sequence = seq;
    rec.timestamp_ns = raw_sys::sys_clock_monotonic_ns();
    rec.error = error;
    rec.stage = stage;
    rec.selected_path = selected_path;
    rec.patched_size = patched_size;
    rec.target_addr = target_addr;
    rec.trampoline_addr = trampoline_addr;
    rec.caller_addr = caller_addr;
    if (orig_words != nullptr) {
      rec.orig_insn_words[0] = orig_words[0];
      rec.orig_insn_words[1] = orig_words[1];
    }
    detail::copy_bounded_str(rec.lib_name, sizeof(rec.lib_name), lib_name);
    detail::copy_bounded_str(rec.sym_name, sizeof(rec.sym_name), sym_name);

    detail::RecordSlot& slot = slots[(seq - 1ULL) % cap];
    uint32_t expected_lock = 0U;
    while (!slot.write_lock.compare_exchange_weak(expected_lock, 1U, std::memory_order_acquire,
                                                  std::memory_order_relaxed)) {
      expected_lock = 0U;
      raw_sys::sys_sched_yield();
    }
    if ((slot.stamp.load(std::memory_order_relaxed) >> 1U) < seq) {
      slot.stamp.store((seq << 1U) | 1ULL, std::memory_order_relaxed);
      std::atomic_thread_fence(std::memory_order_acq_rel);
      detail::volatile_store_record(&slot.rec, rec);
      slot.stamp.store(seq << 1U, std::memory_order_release);
    }
    slot.write_lock.store(0U, std::memory_order_release);
  }
}

int32_t set_capacity(size_t capacity) noexcept {
  if (capacity > kMaxCapacity) return YUKIIHOOK_C_INVALID_ARGUMENT;
  detail::RecorderState& st = detail::state();
  arena::LockGuard<arena::InternalMutex> lock(st.config_mutex);

  if (!st.initialized) {
    const uint32_t init_idx = st.active_view_idx.load(std::memory_order_relaxed) & 1U;
    st.views[init_idx] = {st.default_slots, kDefaultCapacity};
    st.configured_capacity = kDefaultCapacity;
    std::atomic_thread_fence(std::memory_order_release);
    st.initialized = true;
  }

  const uint32_t cur_idx = st.active_view_idx.load(std::memory_order_acquire);
  const size_t cur_cap = st.views[cur_idx].capacity;
  detail::RecordSlot* cur_slots =
      st.views[cur_idx].slots != nullptr ? st.views[cur_idx].slots : st.default_slots;
  if (capacity == cur_cap && !(capacity == kDefaultCapacity && st.dynamic_ring != nullptr)) {
    return YUKIIHOOK_C_SUCCESS;
  }

  const uint32_t next_idx = cur_idx ^ 1U;
  while (st.view_active_ops[next_idx].load(std::memory_order_acquire) != 0U) {
    raw_sys::sys_sched_yield();
  }

  detail::DynamicRing* new_ring = nullptr;
  detail::RecordSlot* new_slots = nullptr;
  if (capacity > 0U) {
    const bool can_use_default =
        capacity <= kDefaultCapacity && (cur_cap == 0U || cur_slots != st.default_slots);
    if (can_use_default) {
      for (size_t i = 0U; i != capacity; ++i) {
        st.default_slots[i].stamp.store(0ULL, std::memory_order_relaxed);
        st.default_slots[i].write_lock.store(0U, std::memory_order_relaxed);
      }
      new_slots = st.default_slots;
    } else {
      const size_t ps = raw_sys::page_size();
      const size_t raw_bytes =
          offsetof(detail::DynamicRing, slots) + (capacity * sizeof(detail::RecordSlot));
      const size_t map_bytes = (raw_bytes + ps - 1U) & ~(ps - 1U);
      void* mem = raw_sys::sys_mmap(nullptr, map_bytes, PROT_READ | PROT_WRITE,
                                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0U);
      if (mem == MAP_FAILED) return YUKIIHOOK_C_OUT_OF_MEMORY;
      raw_sys::sys_set_vma_anon_name(mem, map_bytes, "yukiihook_rec");
      new_ring = static_cast<detail::DynamicRing*>(mem);
      new_ring->capacity = capacity;
      new_ring->mapped_bytes = map_bytes;
      for (size_t i = 0U; i != capacity; ++i) {
        new_ring->slots[i].stamp.store(0ULL, std::memory_order_relaxed);
        new_ring->slots[i].write_lock.store(0U, std::memory_order_relaxed);
      }
      new_slots = new_ring->slots;
    }
  }

  auto migrate_from_old = [&](bool post_switch) noexcept {
    if (capacity == 0U || cur_cap == 0U) return;
    const uint64_t latest = st.next_seq.load(std::memory_order_acquire);
    const uint64_t cleared = st.cleared_seq.load(std::memory_order_acquire);
    if (latest <= cleared) return;
    const size_t keep = post_switch ? capacity : std::min(cur_cap, capacity);
    uint64_t first = latest > keep ? (latest - keep + 1ULL) : 1ULL;
    if (first <= cleared) first = cleared + 1ULL;
    for (uint64_t seq = first; seq <= latest; ++seq) {
      const detail::RecordSlot& old_slot = cur_slots[(seq - 1ULL) % cur_cap];
      const uint64_t expected_stamp = seq << 1U;
      if (old_slot.stamp.load(std::memory_order_acquire) != expected_stamp) continue;
      yukiihook_c_flight_record snap{};
      detail::volatile_load_record(&snap, old_slot.rec);
      std::atomic_thread_fence(std::memory_order_acquire);
      if (old_slot.stamp.load(std::memory_order_relaxed) != expected_stamp) continue;

      detail::RecordSlot& dst_slot = new_slots[(seq - 1ULL) % capacity];
      uint32_t expected_lock = 0U;
      while (!dst_slot.write_lock.compare_exchange_weak(
          expected_lock, 1U, std::memory_order_acquire, std::memory_order_relaxed)) {
        expected_lock = 0U;
        raw_sys::sys_sched_yield();
      }
      if ((dst_slot.stamp.load(std::memory_order_relaxed) >> 1U) < seq) {
        dst_slot.stamp.store((seq << 1U) | 1ULL, std::memory_order_relaxed);
        std::atomic_thread_fence(std::memory_order_acq_rel);
        detail::volatile_store_record(&dst_slot.rec, snap);
        dst_slot.stamp.store(seq << 1U, std::memory_order_release);
      }
      dst_slot.write_lock.store(0U, std::memory_order_release);
    }
  };

  migrate_from_old(false);
  detail::DynamicRing* old_ring = st.dynamic_ring;
  st.dynamic_ring = new_ring;
  st.configured_capacity = capacity;
  st.explicitly_disabled = (capacity == 0U);
  st.views[next_idx] = {new_slots, capacity};
  if (capacity == 0U) {
    const uint64_t target = st.next_seq.load(std::memory_order_acquire);
    uint64_t cur_cleared = st.cleared_seq.load(std::memory_order_relaxed);
    while (cur_cleared < target &&
           !st.cleared_seq.compare_exchange_weak(cur_cleared, target, std::memory_order_release,
                                                 std::memory_order_relaxed)) {
    }
  }
  st.active_view_idx.store(next_idx, std::memory_order_seq_cst);

  while (st.view_active_ops[cur_idx].load(std::memory_order_seq_cst) != 0U) {
    raw_sys::sys_sched_yield();
  }
  migrate_from_old(true);
  st.views[cur_idx] = {nullptr, 0U};

  if (old_ring != nullptr) {
    (void)raw_sys::sys_munmap(old_ring, old_ring->mapped_bytes);
  }
  return YUKIIHOOK_C_SUCCESS;
}

int32_t trim_idle_storage() noexcept {
  detail::RecorderState& st = detail::state();
  bool has_dyn = false;
  bool disabled = false;
  {
    arena::LockGuard<arena::InternalMutex> lock(st.config_mutex);
    has_dyn = (st.dynamic_ring != nullptr);
    disabled = st.explicitly_disabled;
  }
  if (!has_dyn) return YUKIIHOOK_C_SUCCESS;
  return set_capacity(disabled ? 0U : kDefaultCapacity);
}

void clear() noexcept {
  detail::RecorderState& st = detail::state();
  const uint64_t target = st.next_seq.load(std::memory_order_acquire);
  uint64_t cur_cleared = st.cleared_seq.load(std::memory_order_relaxed);
  while (cur_cleared < target &&
         !st.cleared_seq.compare_exchange_weak(cur_cleared, target, std::memory_order_release,
                                               std::memory_order_relaxed)) {
  }
}

int32_t get_records(yukiihook_c_flight_record* out_records, size_t capacity,
                    size_t* out_written) noexcept {
  if (out_written == nullptr || (capacity != 0U && out_records == nullptr)) {
    return YUKIIHOOK_C_NULL_POINTER;
  }
  *out_written = 0U;
  detail::RecorderState& st = detail::state();
  detail::PinnedRingView pinned(st);
  const size_t ring_cap = pinned.capacity;
  if (ring_cap == 0U) {
    return YUKIIHOOK_C_SUCCESS;
  }
  const detail::RecordSlot* slots = pinned.slots;
  const uint64_t latest = st.next_seq.load(std::memory_order_acquire);
  const uint64_t cleared = st.cleared_seq.load(std::memory_order_acquire);
  if (latest <= cleared) {
    return YUKIIHOOK_C_SUCCESS;
  }
  uint64_t first = latest > ring_cap ? (latest - ring_cap + 1ULL) : 1ULL;
  if (first <= cleared) first = cleared + 1ULL;

  if (capacity != 0U && (latest - first + 1ULL) > capacity) {
    first = latest - capacity + 1ULL;
  }

  size_t written = 0U;
  for (uint64_t seq = first; seq <= latest; ++seq) {
    const detail::RecordSlot& slot = slots[(seq - 1ULL) % ring_cap];
    const uint64_t expected_stamp = seq << 1U;
    const uint64_t s1 = slot.stamp.load(std::memory_order_acquire);
    if (s1 != expected_stamp) continue;
    yukiihook_c_flight_record snap{};
    detail::volatile_load_record(&snap, slot.rec);
    std::atomic_thread_fence(std::memory_order_acquire);
    const uint64_t s2 = slot.stamp.load(std::memory_order_relaxed);
    if (s2 != expected_stamp) continue;
    if (written < capacity && out_records != nullptr) {
      out_records[written] = snap;
    }
    ++written;
  }
  *out_written = capacity == 0U ? written : std::min(written, capacity);
  return YUKIIHOOK_C_SUCCESS;
}

// Async-signal-safe crash dump: lock-free, allocation-free, stack-formatted raw write().
int32_t dump_records_fd(int fd) noexcept {
  const int saved_errno = errno;
  struct ErrnoGuard {
    int saved;
    ~ErrnoGuard() { errno = saved; }
  } errno_guard{saved_errno};

  if (fd < 0) return YUKIIHOOK_C_INVALID_ARGUMENT;
  static constexpr char kHeader[] = "=== YukiIhook Flight Recorder ===\n";
  if (!raw_sys::sys_write_all(fd, kHeader, sizeof(kHeader) - 1U)) {
    return YUKIIHOOK_C_PERMISSION_DENIED;
  }

  detail::RecorderState& st = detail::state();
  detail::PinnedRingView pinned(st);

  const size_t ring_cap = pinned.capacity;
  const detail::RecordSlot* slots = pinned.slots;
  const uint64_t latest = st.next_seq.load(std::memory_order_acquire);
  const uint64_t cleared = st.cleared_seq.load(std::memory_order_acquire);
  if (ring_cap == 0U || latest <= cleared) {
    static constexpr char kEmpty[] = "(empty)\n";
    if (!raw_sys::sys_write_all(fd, kEmpty, sizeof(kEmpty) - 1U)) {
      return YUKIIHOOK_C_PERMISSION_DENIED;
    }
    return YUKIIHOOK_C_SUCCESS;
  }

  uint64_t first = latest > ring_cap ? (latest - ring_cap + 1ULL) : 1ULL;
  if (first <= cleared) first = cleared + 1ULL;

  for (uint64_t seq = first; seq <= latest; ++seq) {
    const detail::RecordSlot& slot = slots[(seq - 1ULL) % ring_cap];
    const uint64_t expected_stamp = seq << 1U;
    const uint64_t s1 = slot.stamp.load(std::memory_order_acquire);
    if (s1 != expected_stamp) continue;
    yukiihook_c_flight_record snap{};
    detail::volatile_load_record(&snap, slot.rec);
    std::atomic_thread_fence(std::memory_order_acquire);
    if (slot.stamp.load(std::memory_order_relaxed) != expected_stamp) continue;

    char line[384];
    size_t pos = 0U;
    constexpr size_t kCap = sizeof(line) - 2U;
    pos = detail::append_str(line, pos, kCap, "[#");
    pos = detail::append_u64_dec(line, pos, kCap, snap.sequence);
    pos = detail::append_str(line, pos, kCap, " t=");
    pos = detail::append_u64_dec(line, pos, kCap, snap.timestamp_ns);
    pos = detail::append_str(line, pos, kCap, "ns] op=");
    pos = detail::append_str(line, pos, kCap, detail::op_name(snap.operation));
    pos = detail::append_str(line, pos, kCap, " err=");
    pos = detail::append_i32_dec(line, pos, kCap, snap.error);
    pos = detail::append_str(line, pos, kCap, " stage=");
    pos = detail::append_u64_dec(line, pos, kCap, snap.stage);
    pos = detail::append_str(line, pos, kCap, " path=");
    pos = detail::append_u64_dec(line, pos, kCap, snap.selected_path);
    pos = detail::append_str(line, pos, kCap, " target=");
    pos = detail::append_hex_u64(line, pos, kCap, snap.target_addr);
    pos = detail::append_str(line, pos, kCap, " tramp=");
    pos = detail::append_hex_u64(line, pos, kCap, snap.trampoline_addr);
    pos = detail::append_str(line, pos, kCap, " patch=");
    pos = detail::append_u64_dec(line, pos, kCap, snap.patched_size);
    pos = detail::append_str(line, pos, kCap, "B insn=[");
    pos = detail::append_hex_u64(line, pos, kCap, snap.orig_insn_words[0], 8U);
    pos = detail::append_str(line, pos, kCap, ",");
    pos = detail::append_hex_u64(line, pos, kCap, snap.orig_insn_words[1], 8U);
    pos = detail::append_str(line, pos, kCap, "]");
    if (snap.lib_name[0] != '\0' || snap.sym_name[0] != '\0') {
      pos = detail::append_str(line, pos, kCap, " sym=");
      pos = detail::append_str(line, pos, kCap, snap.lib_name);
      pos = detail::append_str(line, pos, kCap, "!");
      pos = detail::append_str(line, pos, kCap, snap.sym_name);
    }
    line[pos++] = '\n';
    if (!raw_sys::sys_write_all(fd, line, pos)) {
      return YUKIIHOOK_C_PERMISSION_DENIED;
    }
  }
  return YUKIIHOOK_C_SUCCESS;
}

bool enumerate_recorder_mapping(uintptr_t* base_out, size_t* size_out) noexcept {
  if (base_out == nullptr || size_out == nullptr) return false;
  *base_out = 0U;
  *size_out = 0U;
  detail::RecorderState& st = detail::state();
  arena::LockGuard<arena::InternalMutex> lock(st.config_mutex);
  if (st.dynamic_ring == nullptr || st.dynamic_ring->mapped_bytes == 0U) return false;
  *base_out = reinterpret_cast<uintptr_t>(st.dynamic_ring);
  *size_out = st.dynamic_ring->mapped_bytes;
  return true;
}

}  // namespace yukiihook::recorder

#endif  // YUKIIHOOK_ENABLE_RECORDER
