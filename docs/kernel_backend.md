# Kernel Patch Backend Integration Guide

YukiIhook keeps its core library completely decoupled from any specific kernel
module or UAPI header. Hosts with kernel-assisted text patching (for example,
KernelSU/YukiSU or a custom LKM) plug into YukiIhook by registering a
`yukiihook_c_patch_backend` with `kind = YUKIIHOOK_C_BACKEND_KERNEL`.

## Backend Capabilities

Set `capabilities` on `yukiihook_c_patch_backend` (C) or `yukiihook::PatchBackend`
(C++17) to advertise what the kernel patcher handles natively:

| Capability flag | Effect in YukiIhook |
| --- | --- |
| `YUKIIHOOK_C_BACKEND_CAP_CROSS_PAGE` | Invokes `patch_checked` once for ranges spanning a page boundary instead of splitting into two `CROSS_PAGE_SPLIT` calls. |
| `YUKIIHOOK_C_BACKEND_CAP_NO_USERSPACE_QUIESCE` | Skips userspace `QuiesceGuard` (`tgkill` thread freeze) when the kernel performs its own stop-machine/MM synchronization. `YUKIIHOOK_C_PATCH_FLAG_QUIESCED` is not set. |
| `YUKIIHOOK_C_BACKEND_CAP_KERNEL_ICACHE_SYNC` | Skips userspace native instruction-cache sync (`__builtin___clear_cache` / ARM32 `cacheflush` syscall `0x0f0002`) when the kernel already flushes D-cache and broadcasts I-cache invalidation across all CPUs. On ARM32 Tango translation environments, or when `uninstall(kDiscardCowPages)` falls back to built-in userspace `MADV_DONTNEED`, YukiIhook still executes userspace instruction sync. |
| `YUKIIHOOK_C_BACKEND_CAP_NO_COW` | Disables the built-in `MADV_DONTNEED` CoW discard fallback when `discard_cow == NULL` (appropriate when the kernel patches via `kmap`/remapped aliases without dirtying a private CoW page). |

Capabilities are rejected on `YUKIIHOOK_C_BACKEND_USERSPACE` and
`YUKIIHOOK_C_BACKEND_AUTO`.

## Security And Atomicity Prerequisites

A kernel `patch_checked` implementation must uphold the same checked-write
contract as the built-in userspace backend:

1. **Expected-bytes verification**: Verify all `len` bytes at `addr` match
   `expected` before modifying the target page; return
   `YUKIIHOOK_C_PATCH_RESULT_REJECTED` (`0`) without modifying target memory on
   mismatch.
2. **Atomic/quiesced update**: Ensure concurrent readers never observe torn
   multi-instruction prologues (either single-word atomic write or kernel
   synchronization/stop-machine if advertising `NO_USERSPACE_QUIESCE`).
3. **Cache coherency**: If advertising `KERNEL_ICACHE_SYNC`, clean D-cache to
   PoU and broadcast I-cache invalidation across inner-shareable CPUs before
   returning `YUKIIHOOK_C_PATCH_RESULT_APPLIED` (`1`).
4. **Indeterminate reporting**: Return `YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE`
   (`2`) whenever target memory state or permissions cannot be confirmed after a
   partial write; YukiIhook will transition the hook to `Indeterminate` and
   retain trampolines safely.
5. **Privilege boundary**: Restrict kernel patching ioctls to authorized
   callers and validate target VMAs inside the kernel before writing.

## Decoupled Reference Adapter (`KSU_IOCTL_YZ_PATCH_TEXT_V2` Style)

The following host-side adapter illustrates how a consumer wraps a kernel
checked-patch ioctl without coupling `libyukiihook` to kernel UAPI headers:

```c
#include <errno.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "yukiihook.h"

/* Host-defined UAPI layout matching a checked-patch kernel ioctl. */
struct host_patch_text_v2_cmd {
  int32_t pid;
  uint32_t len;
  uint64_t addr;
  uint8_t expected[64];
  uint8_t replacement[64];
  uint32_t result; /* 0 = REJECTED, 1 = APPLIED, 2 = INDETERMINATE */
  uint32_t reserved;
};

struct host_kernel_ctx {
  int driver_fd;
  unsigned long ioctl_cmd;
};

static uint8_t host_kernel_patch_checked(uintptr_t addr, const void* expected,
                                         const void* replacement, size_t len,
                                         uint32_t flags, void* user_data) {
  (void)flags;
  const struct host_kernel_ctx* ctx = (const struct host_kernel_ctx*)user_data;
  if (ctx == NULL || ctx->driver_fd < 0 || len == 0 || len > 64U)
    return YUKIIHOOK_C_PATCH_RESULT_REJECTED;

  struct host_patch_text_v2_cmd cmd;
  memset(&cmd, 0, sizeof(cmd));
  cmd.pid = (int32_t)getpid();
  cmd.len = (uint32_t)len;
  cmd.addr = (uint64_t)addr;
  memcpy(cmd.expected, expected, len);
  memcpy(cmd.replacement, replacement, len);

  if (ioctl(ctx->driver_fd, ctx->ioctl_cmd, &cmd) != 0)
    return YUKIIHOOK_C_PATCH_RESULT_REJECTED;

  if (cmd.result <= YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE)
    return (uint8_t)cmd.result;
  return YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE;
}

int32_t register_host_kernel_backend(struct host_kernel_ctx* ctx) {
  yukiihook_c_patch_backend backend;
  memset(&backend, 0, sizeof(backend));
  backend.struct_size = sizeof(backend);
  backend.kind = YUKIIHOOK_C_BACKEND_KERNEL;
  backend.patch_checked = host_kernel_patch_checked;
  backend.discard_cow = NULL;
  backend.user_data = ctx;
  backend.capabilities = YUKIIHOOK_C_BACKEND_CAP_CROSS_PAGE |
                         YUKIIHOOK_C_BACKEND_CAP_KERNEL_ICACHE_SYNC;
  return yukiihook_c_set_backend(&backend);
}
```
