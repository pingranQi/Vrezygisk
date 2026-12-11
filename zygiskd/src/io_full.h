#ifndef VREZYGISK_IO_FULL_H
#define VREZYGISK_IO_FULL_H

#include <errno.h>
#include <stddef.h>
#include <sys/types.h>
#include <unistd.h>

/* Stream framing helpers: succeed only after the complete frame is transferred. */
static inline int vex_read_full(int fd, void *buffer, size_t length) {
  unsigned char *cursor = (unsigned char *)buffer;
  size_t done = 0;

  while (done < length) {
    ssize_t ret = read(fd, cursor + done, length - done);
    if (ret > 0) {
      done += (size_t)ret;
      continue;
    }
    if (ret == 0) {
      errno = ECONNRESET;
      return -1;
    }
    if (errno == EINTR) continue;
    return -1;
  }
  return 0;
}

static inline int vex_write_full(int fd, const void *buffer, size_t length) {
  const unsigned char *cursor = (const unsigned char *)buffer;
  size_t done = 0;

  while (done < length) {
    ssize_t ret = write(fd, cursor + done, length - done);
    if (ret > 0) {
      done += (size_t)ret;
      continue;
    }
    if (ret == 0) {
      errno = EIO;
      return -1;
    }
    if (errno == EINTR) continue;
    return -1;
  }
  return 0;
}

#endif
