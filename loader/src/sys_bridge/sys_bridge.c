#include <elf.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "sys_bridge.h"

#ifndef __NR_pidfd_open
#if defined(__aarch64__) || defined(__x86_64__)
#define __NR_pidfd_open 434
#else
#define __NR_pidfd_open -1
#endif
#endif

/* Android APS2 packed relocation flags */
#define APS2_RELOCATION_GROUPED_BY_INFO_FLAG      (1ULL << 0)
#define APS2_RELOCATION_GROUPED_BY_OFFSET_DELTA_FLAG (1ULL << 1)
#define APS2_RELOCATION_GROUPED_BY_ADDEND_FLAG    (1ULL << 2)
#define APS2_RELOCATION_GROUP_HAS_ADDEND_FLAG     (1ULL << 3)

static bool read_sleb128(const uint8_t *data, size_t size, size_t *pos,
                         int64_t *out) {
  int64_t result = 0;
  unsigned int shift = 0;
  uint8_t byte = 0;

  while (*pos < size) {
    byte = data[(*pos)++];
    if (shift < 63) {
      result |= ((int64_t)(byte & 0x7f)) << shift;
    } else if (shift == 63) {
      if ((byte & 0x7f) != 0 && (byte & 0x7f) != 0x7f) return false;
      result |= ((int64_t)(byte & 0x01)) << 63;
    } else {
      return false;
    }
    shift += 7;
    if ((byte & 0x80) == 0) {
      if (shift < 64 && (byte & 0x40) != 0)
        result |= -((int64_t)1 << shift);
      *out = result;
      return true;
    }
  }
  return false;
}

static bool read_uleb128(const uint8_t *data, size_t size, size_t *pos,
                         uint64_t *out) {
  uint64_t result = 0;
  unsigned int shift = 0;
  while (*pos < size) {
    uint8_t byte = data[(*pos)++];
    if (shift >= 64) return false;
    if (shift == 63 && (byte & 0x7e) != 0) return false;
    result |= ((uint64_t)(byte & 0x7f)) << shift;
    if ((byte & 0x80) == 0) {
      *out = result;
      return true;
    }
    shift += 7;
  }
  return false;
}

ssize_t sys_bridge_decode_aps2(const uint8_t *data, size_t size,
                               sys_bridge_rela_cb cb, void *ctx) {
  if (data == NULL || size < 4 || cb == NULL) return -1;
  if (memcmp(data, "APS2", 4) != 0) return -1;

  size_t pos = 4;
  uint64_t num_relocs = 0;
  uint64_t r_offset = 0;
  if (!read_uleb128(data, size, &pos, &num_relocs)) return -1;
  if (!read_uleb128(data, size, &pos, &r_offset)) return -1;

  uint64_t decoded = 0;
  int64_t r_addend = 0;

  while (decoded < num_relocs) {
    uint64_t group_size = 0;
    uint64_t group_flags = 0;
    if (!read_uleb128(data, size, &pos, &group_size)) return -1;
    if (!read_uleb128(data, size, &pos, &group_flags)) return -1;
    if (group_size > num_relocs - decoded) return -1;

    uint64_t r_offset_delta = 0;
    if (group_flags & APS2_RELOCATION_GROUPED_BY_OFFSET_DELTA_FLAG) {
      if (!read_uleb128(data, size, &pos, &r_offset_delta)) return -1;
    }

    uint64_t r_info = 0;
    if (group_flags & APS2_RELOCATION_GROUPED_BY_INFO_FLAG) {
      if (!read_uleb128(data, size, &pos, &r_info)) return -1;
    }

    const bool has_addend = (group_flags & APS2_RELOCATION_GROUP_HAS_ADDEND_FLAG) != 0;
    const bool grouped_addend =
        (group_flags & APS2_RELOCATION_GROUPED_BY_ADDEND_FLAG) != 0;
    if (has_addend && grouped_addend) {
      int64_t delta = 0;
      if (!read_sleb128(data, size, &pos, &delta)) return -1;
      r_addend += delta;
    } else if (!has_addend) {
      r_addend = 0;
    }

    for (uint64_t i = 0; i < group_size; ++i) {
      if ((group_flags & APS2_RELOCATION_GROUPED_BY_OFFSET_DELTA_FLAG) == 0) {
        if (!read_uleb128(data, size, &pos, &r_offset_delta)) return -1;
      }
      r_offset += r_offset_delta;

      if ((group_flags & APS2_RELOCATION_GROUPED_BY_INFO_FLAG) == 0) {
        if (!read_uleb128(data, size, &pos, &r_info)) return -1;
      }

      if (has_addend && !grouped_addend) {
        int64_t delta = 0;
        if (!read_sleb128(data, size, &pos, &delta)) return -1;
        r_addend += delta;
      }

      cb(r_offset, r_info, r_addend, ctx);
    }

    decoded += group_size;
  }

  return (ssize_t)decoded;
}

int sys_bridge_pidfd_open(pid_t pid) {
#if __NR_pidfd_open < 0
  (void)pid;
  errno = ENOSYS;
  return -1;
#else
  return (int)syscall(__NR_pidfd_open, pid, 0U);
#endif
}

bool sys_bridge_pidfd_supported(void) {
  int fd = sys_bridge_pidfd_open(getpid());
  if (fd >= 0) {
    close(fd);
    return true;
  }
  return errno != ENOSYS && errno != EINVAL;
}

int sys_bridge_wait_pidfd(int pidfd, int timeout_ms) {
  if (pidfd < 0) return -1;

  int epfd = epoll_create1(EPOLL_CLOEXEC);
  if (epfd == -1) return -1;

  struct epoll_event ev = {
    .events = EPOLLIN,
    .data.fd = pidfd
  };
  if (epoll_ctl(epfd, EPOLL_CTL_ADD, pidfd, &ev) == -1) {
    int saved = errno;
    close(epfd);
    errno = saved;
    return -1;
  }

  struct epoll_event out;
  int rc;
  do {
    rc = epoll_wait(epfd, &out, 1, timeout_ms);
  } while (rc == -1 && errno == EINTR);

  int saved = errno;
  close(epfd);
  errno = saved;
  return rc;
}

bool sys_bridge_patch_got_slot(uintptr_t slot_addr, uintptr_t new_fn,
                               uintptr_t *out_orig) {
  if (slot_addr == 0 || new_fn == 0) return false;

  long page_val = sysconf(_SC_PAGESIZE);
  if (page_val <= 0) return false;
  uintptr_t page_size = (uintptr_t)page_val;
  uintptr_t page_start = slot_addr & ~(page_size - 1U);

  if (mprotect((void *)page_start, page_size, PROT_READ | PROT_WRITE) == -1)
    return false;

  uintptr_t *slot = (uintptr_t *)slot_addr;
  if (out_orig != NULL) *out_orig = *slot;
  *slot = new_fn;

  (void)mprotect((void *)page_start, page_size, PROT_READ);
  return true;
}

enum sys_bridge_status sys_bridge_init(void) {
  if (!sys_bridge_pidfd_supported())
    return SYS_BRIDGE_FALLBACK_PTRACE;

  /*
   * Actual PID 1 injection is coordinated by the monitor/loader when running on
   * a dynamic init binary. Returning OK indicates runtime support is available;
   * static init or startup timeout (> SYS_BRIDGE_STARTUP_TIMEOUT_MS) causes
   * the monitor to fall back cleanly to ptrace.
   */
  return SYS_BRIDGE_OK;
}
