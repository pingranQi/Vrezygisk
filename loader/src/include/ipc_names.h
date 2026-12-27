#ifndef RZ_IPC_NAMES_H
#define RZ_IPC_NAMES_H

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#ifndef RZ_RUNTIME_DIR
#define RZ_RUNTIME_DIR "/data/system_de/0/.rz"
#endif

#define RZ_IPC_TOKEN_LEN 16

static inline bool rz_ipc_random_hex(char out[RZ_IPC_TOKEN_LEN + 1]) {
  uint8_t bytes[RZ_IPC_TOKEN_LEN / 2];
  int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
  if (fd == -1) return false;

  size_t off = 0;
  while (off < sizeof(bytes)) {
    ssize_t n = read(fd, bytes + off, sizeof(bytes) - off);
    if (n <= 0) {
      if (n == -1 && errno == EINTR) continue;
      close(fd);
      return false;
    }
    off += (size_t)n;
  }
  close(fd);

  static const char hex[] = "0123456789abcdef";
  for (size_t i = 0; i < sizeof(bytes); ++i) {
    out[i * 2] = hex[(bytes[i] >> 4) & 0x0f];
    out[i * 2 + 1] = hex[bytes[i] & 0x0f];
  }
  out[RZ_IPC_TOKEN_LEN] = '\0';
  return true;
}

/*
 * Build an abstract AF_UNIX sockaddr_un (`\0<name>`).
 * Returns exact socklen_t to pass to bind()/connect()/sendto(), or 0 on error.
 */
static inline socklen_t rz_ipc_fill_abstract_addr(struct sockaddr_un *addr,
                                                  const char *name) {
  if (addr == NULL || name == NULL) return 0;
  size_t name_len = strlen(name);
  if (name_len == 0 || name_len + 1 >= sizeof(addr->sun_path)) return 0;

  memset(addr, 0, sizeof(*addr));
  addr->sun_family = AF_UNIX;
  addr->sun_path[0] = '\0';
  memcpy(addr->sun_path + 1, name, name_len);
  return (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + name_len);
}

static inline bool rz_ipc_is_valid_token(const char *token) {
  if (token == NULL) return false;
  size_t n = strlen(token);
  if (n < 8 || n > 64) return false;
  for (size_t i = 0; i < n; ++i) {
    char c = token[i];
    bool ok = (c >= '0' && c <= '9') ||
              (c >= 'a' && c <= 'f') ||
              (c >= 'A' && c <= 'F');
    if (!ok) return false;
  }
  return true;
}

/*
 * Read a per-boot abstract socket token from `<dir>/<filename>`.
 * Falls back to empty string / false if absent or invalid.
 */
static inline bool rz_ipc_read_token(const char *dir, const char *filename,
                                     char *out, size_t out_cap) {
  if (dir == NULL || filename == NULL || out == NULL || out_cap < RZ_IPC_TOKEN_LEN + 1)
    return false;

  char path[256];
  int plen = snprintf(path, sizeof(path), "%s/%s", dir, filename);
  if (plen < 0 || (size_t)plen >= sizeof(path)) return false;

  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (fd == -1) return false;

  ssize_t n = read(fd, out, out_cap - 1);
  close(fd);
  if (n <= 0) return false;

  out[n] = '\0';
  out[strcspn(out, "\r\n")] = '\0';
  if (!rz_ipc_is_valid_token(out)) {
    out[0] = '\0';
    return false;
  }
  return true;
}

static inline bool rz_ipc_write_token(const char *dir, const char *filename,
                                      const char *token) {
  if (dir == NULL || filename == NULL || !rz_ipc_is_valid_token(token))
    return false;

  char path[256];
  int plen = snprintf(path, sizeof(path), "%s/%s", dir, filename);
  if (plen < 0 || (size_t)plen >= sizeof(path)) return false;

  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (fd == -1) return false;

  size_t len = strlen(token);
  size_t off = 0;
  while (off < len) {
    ssize_t n = write(fd, token + off, len - off);
    if (n <= 0) {
      if (n == -1 && errno == EINTR) continue;
      close(fd);
      unlink(path);
      return false;
    }
    off += (size_t)n;
  }
  close(fd);
  return true;
}

#endif /* RZ_IPC_NAMES_H */
