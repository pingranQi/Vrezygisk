#include <stdlib.h>
#include <string.h>
#include <errno.h>

#include <unistd.h>
#include <sys/socket.h>

#include "logging.h"

#include "socket_utils.h"

/* The current native-size IPC fields are an LP64-only wire contract. */
_Static_assert(sizeof(size_t) == sizeof(uint64_t),
               "daemon IPC requires 64-bit size_t on both peers");

/* TODO: Perhaps merge the write and read functions?
           Their signature and a single function changes. */
ssize_t write_loop(int fd, const void *buf, size_t count) {
  size_t written = 0;
  while (written < count) {
    ssize_t ret = TEMP_FAILURE_RETRY(write(fd, (const char *)buf + written, count - written));
    if (ret == -1) {
      if (errno == EAGAIN) {
        LOGW("Got EAGAIN while writing to fd %d, retrying...\n", fd);

        /* INFO: Sleep for 1ms*/
        usleep(1000);

        continue;
      }

      PLOGE("write");

      return -1;
    }

    if (ret == 0) return written;

    written += ret;
  }

  return (ssize_t)written;
}

ssize_t read_loop_offset(int fd, void *buf, size_t count, off_t offset) {
  size_t read_bytes = 0;
  while (read_bytes < count) {
    ssize_t ret;
    if (offset == 0) ret = TEMP_FAILURE_RETRY(read(fd, (char *)buf + read_bytes, count - read_bytes));
    else ret = TEMP_FAILURE_RETRY(pread(fd, (char *)buf + read_bytes, count - read_bytes, offset + read_bytes));
    if (ret == -1) {
      if (errno == EAGAIN) {
        LOGW("Got EAGAIN while reading from fd %d, retrying...\n", fd);

        /* INFO: Sleep for 1ms*/
        usleep(1000);

        continue;
      }

      PLOGE("read");

      return -1;
    }

    if (ret == 0) return read_bytes;

    read_bytes += ret;
  }

  return (ssize_t)read_bytes;
}

ssize_t read_loop(int fd, void *buf, size_t count) {
  return read_loop_offset(fd, buf, count, 0);
}

ssize_t write_fd(int fd, int sendfd) {
  char cmsgbuf[CMSG_SPACE(sizeof(int))];
  char buf[1] = { 0 };

  struct iovec iov = {
    .iov_base = buf,
    .iov_len = 1
  };

  struct msghdr msg = {
    .msg_iov = &iov,
    .msg_iovlen = 1,
    .msg_control = cmsgbuf,
    .msg_controllen = sizeof(cmsgbuf)
  };

  struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
  cmsg->cmsg_len = CMSG_LEN(sizeof(int));
  cmsg->cmsg_level = SOL_SOCKET;
  cmsg->cmsg_type = SCM_RIGHTS;

  memcpy(CMSG_DATA(cmsg), &sendfd, sizeof(int));

  ssize_t ret = sendmsg(fd, &msg, MSG_NOSIGNAL);
  if (ret == -1) {
    PLOGE("sendmsg");

    return -1;
  }

  return ret;
}

/* TODO: Standardize how to log errors */
int read_fd(int fd) {
  char cmsgbuf[CMSG_SPACE(sizeof(int))];
  char payload = 0;
  struct iovec iov = {
    .iov_base = &payload,
    .iov_len = sizeof(payload)
  };
  struct msghdr msg = {
    .msg_iov = &iov,
    .msg_iovlen = 1,
    .msg_control = cmsgbuf,
    .msg_controllen = sizeof(cmsgbuf)
  };

  /* Set close-on-exec atomically to avoid leaking received descriptors. */
  ssize_t ret = TEMP_FAILURE_RETRY(recvmsg(fd, &msg, MSG_WAITALL | MSG_CMSG_CLOEXEC));
  if (ret == -1) {
    PLOGE("recvmsg");
    return -1;
  }

  int received_fd = -1;
  size_t received_count = 0;
  for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
       cmsg != NULL; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
    if (cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS ||
        cmsg->cmsg_len < CMSG_LEN(0)) continue;

    size_t data_len = cmsg->cmsg_len - CMSG_LEN(0);
    if (data_len % sizeof(int) != 0) continue;

    size_t count = data_len / sizeof(int);
    const int *fds = (const int *)CMSG_DATA(cmsg);
    for (size_t i = 0; i < count; ++i) {
      if (received_count++ == 0) received_fd = fds[i];
      else close(fds[i]);
    }
  }

  if (ret != (ssize_t)sizeof(payload)) {
    if (ret == -1) PLOGE("recvmsg");
    else LOGE("read_fd received an incomplete control-message payload");
  }

  if (ret != (ssize_t)sizeof(payload) ||
      (msg.msg_flags & MSG_CTRUNC) != 0 || received_count != 1 ||
      received_fd < 0) {
    if (received_fd >= 0) close(received_fd);
    LOGE("Failed to receive exactly one complete fd in read_fd");
    return -1;
  }

  return received_fd;
}

ssize_t write_string(int fd, const char *str) {
  if (str == NULL) {
    LOGE("Failed to write string: NULL input.\\n");
    return -1;
  }

  size_t str_len = strlen(str);
  /* Reject oversized IPC fields before writing a frame the peer will refuse. */
  if (str_len > (1u << 20)) {
    LOGE("Failed to write string: Length %zu is out of bounds.\n", str_len);
    return -1;
  }
  ssize_t write_bytes = write_loop(fd, &str_len, sizeof(size_t));
  if (write_bytes != (ssize_t)sizeof(size_t)) {
    LOGE("Failed to write string length: Not all bytes were written (%zd != %zu).\n", write_bytes, sizeof(size_t));

    return -1;
  }

  write_bytes = write_loop(fd, str, str_len);
  if (write_bytes != (ssize_t)str_len) {
    LOGE("Failed to write string: Promised bytes doesn't exist (%zd != %zu).\n", write_bytes, str_len);

    return -1;
  }

  return write_bytes;
}

char *read_string(int fd) {
  size_t str_len = 0;
  ssize_t read_bytes = read_loop(fd, &str_len, sizeof(size_t));
  if (read_bytes != (ssize_t)sizeof(size_t)) {
    LOGE("Failed to read string length: Not all bytes were read (%zd != %zu).\n", read_bytes, sizeof(size_t));

    return NULL;
  }

  /* A peer-controlled length must not drive an unbounded allocation. */
  if (str_len > (1u << 20)) {
    LOGE("Failed to read string: Length %zu is out of bounds.\n", str_len);
    return NULL;
  }

  char *buf = malloc(str_len + 1);
  if (buf == NULL) {
    PLOGE("allocate memory for string");

    return NULL;
  }

  read_bytes = read_loop(fd, buf, str_len);
  if (read_bytes != (ssize_t)str_len) {
    LOGE("Failed to read string: Promised bytes doesn't exist (%zd != %zu).\n", read_bytes, str_len);

    free(buf);

    return NULL;
  }

  buf[str_len] = '\0';

  return buf;
}

#define write_func(type)                       \
  ssize_t write_## type(int fd, type val) {    \
    return write_loop(fd, &val, sizeof(type)); \
  }

#define read_func(type)                      \
  ssize_t read_## type(int fd, type *val) {  \
    return read_loop(fd, val, sizeof(type)); \
  }

write_func(uint8_t)
read_func(uint8_t)

write_func(uint32_t)
read_func(uint32_t)

write_func(size_t)
read_func(size_t)
