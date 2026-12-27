#ifndef SYS_BRIDGE_H
#define SYS_BRIDGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define SYS_BRIDGE_STARTUP_TIMEOUT_MS 4000

enum sys_bridge_status {
  SYS_BRIDGE_OK = 0,
  SYS_BRIDGE_FALLBACK_PTRACE = 1,
  SYS_BRIDGE_ERROR = -1
};

/*
 * Check whether the host kernel supports pidfd_open() (Linux 5.3+).
 */
bool sys_bridge_pidfd_supported(void);

/*
 * Open a pidfd for `pid` using SYS_pidfd_open. Returns fd >= 0 or -1.
 */
int sys_bridge_pidfd_open(pid_t pid);

/*
 * Decode Android APS2 packed relocation stream (DT_ANDROID_RELA / DT_ANDROID_REL)
 * into a callback receiving (r_offset, r_info, r_addend).
 * Returns number of decoded relocations, or -1 on malformed stream.
 */
typedef void (*sys_bridge_rela_cb)(uint64_t r_offset, uint64_t r_info,
                                   int64_t r_addend, void *ctx);

ssize_t sys_bridge_decode_aps2(const uint8_t *data, size_t size,
                               sys_bridge_rela_cb cb, void *ctx);

/*
 * Patch a single GOT slot safely with mprotect(PROT_READ|PROT_WRITE) and
 * restore its previous protection. Saves the original target pointer if
 * `out_orig` is non-NULL.
 */
bool sys_bridge_patch_got_slot(uintptr_t slot_addr, uintptr_t new_fn,
                               uintptr_t *out_orig);

/*
 * Wait for a child/target pidfd to become readable (process exit) via epoll,
 * capped at `timeout_ms`. Returns 1 if exited, 0 on timeout, -1 on error.
 */
int sys_bridge_wait_pidfd(int pidfd, int timeout_ms);

/*
 * Initialize the resident init bridge and report whether ptrace fallback is
 * required (e.g., static init, missing pidfd_open, or startup timeout).
 */
enum sys_bridge_status sys_bridge_init(void);

#endif /* SYS_BRIDGE_H */
