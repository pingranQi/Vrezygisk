#ifndef RZ_BOOTLOOP_GUARD_H
#define RZ_BOOTLOOP_GUARD_H

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define RZ_BOOTLOOP_MAX_ATTEMPTS 2U

/*
 * Track consecutive incomplete boots in `<state_dir>/boot_attempts`.
 * Returns true if the counter reached RZ_BOOTLOOP_MAX_ATTEMPTS (enter safe mode).
 */
static inline unsigned int rz_bootloop_read_attempts(const char *path) {
  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (fd == -1) return 0;

  char buf[32] = { 0 };
  ssize_t n = read(fd, buf, sizeof(buf) - 1);
  close(fd);
  if (n <= 0) return 0;

  char *end = NULL;
  unsigned long val = strtoul(buf, &end, 10);
  if (end == buf || val > 1000UL) return 0;
  return (unsigned int)val;
}

static inline bool rz_bootloop_write_attempts(const char *path,
                                              unsigned int attempts) {
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (fd == -1) return false;

  char buf[32];
  int len = snprintf(buf, sizeof(buf), "%u\n", attempts);
  if (len <= 0 || (size_t)len >= sizeof(buf)) {
    close(fd);
    return false;
  }

  ssize_t written = write(fd, buf, (size_t)len);
  close(fd);
  return written == len;
}

static inline bool rz_bootloop_begin_boot(const char *state_dir,
                                          unsigned int *out_attempts) {
  char path[256];
  int plen = snprintf(path, sizeof(path), "%s/boot_attempts", state_dir);
  if (plen < 0 || (size_t)plen >= sizeof(path)) {
    if (out_attempts) *out_attempts = 0;
    return false;
  }

  unsigned int prev = rz_bootloop_read_attempts(path);
  unsigned int next = prev < 100U ? prev + 1U : prev;
  (void)rz_bootloop_write_attempts(path, next);
  if (out_attempts) *out_attempts = next;
  return prev >= RZ_BOOTLOOP_MAX_ATTEMPTS;
}

static inline void rz_bootloop_mark_healthy(const char *state_dir) {
  char path[256];
  int plen = snprintf(path, sizeof(path), "%s/boot_attempts", state_dir);
  if (plen < 0 || (size_t)plen >= sizeof(path)) return;
  (void)unlink(path);
}

#endif /* RZ_BOOTLOOP_GUARD_H */
