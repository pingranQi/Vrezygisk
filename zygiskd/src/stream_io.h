#ifndef ZYGISKD_STREAM_IO_H
#define ZYGISKD_STREAM_IO_H

#include <errno.h>
#include <sys/types.h>
#include <unistd.h>

/*
 * SOCK_STREAM does not preserve write boundaries. Retry EINTR and complete
 * short transfers; return a short count on EOF so callers can reject truncation.
 */
static inline ssize_t rzd_write_full(int fd, const void *data, size_t size) {
  const unsigned char *cursor = (const unsigned char *)data;
  size_t done = 0;

  while (done < size) {
    ssize_t n = write(fd, cursor + done, size - done);
    if (n == -1 && errno == EINTR) continue;
    if (n <= 0) return done != 0 ? (ssize_t)done : n;
    done += (size_t)n;
  }

  return (ssize_t)done;
}

static inline ssize_t rzd_read_full(int fd, void *data, size_t size) {
  unsigned char *cursor = (unsigned char *)data;
  size_t done = 0;

  while (done < size) {
    ssize_t n = read(fd, cursor + done, size - done);
    if (n == -1 && errno == EINTR) continue;
    if (n <= 0) return done != 0 ? (ssize_t)done : n;
    done += (size_t)n;
  }

  return (ssize_t)done;
}

#endif /* ZYGISKD_STREAM_IO_H */
