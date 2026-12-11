#ifndef VREZYGISK_FD_TRANSFER_H
#define VREZYGISK_FD_TRANSFER_H

#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

/* Send exactly one descriptor with a one-byte stream marker. */
static inline int vex_send_fd(int socket_fd, int send_fd) {
  if (send_fd < 0) {
    errno = EBADF;
    return -1;
  }

  char marker = 0;
  char control[CMSG_SPACE(sizeof(int))];
  struct iovec iov = { .iov_base = &marker, .iov_len = sizeof(marker) };
  struct msghdr msg = {
    .msg_iov = &iov,
    .msg_iovlen = 1,
    .msg_control = control,
    .msg_controllen = sizeof(control)
  };

  struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
  cmsg->cmsg_len = CMSG_LEN(sizeof(int));
  cmsg->cmsg_level = SOL_SOCKET;
  cmsg->cmsg_type = SCM_RIGHTS;
  memcpy(CMSG_DATA(cmsg), &send_fd, sizeof(send_fd));

  ssize_t ret;
  do {
    ret = sendmsg(socket_fd, &msg, 0);
  } while (ret < 0 && errno == EINTR);

  if (ret != (ssize_t)sizeof(marker)) {
    if (ret >= 0) errno = EIO;
    return -1;
  }
  return 0;
}

/*
 * Receive exactly one descriptor. Collect and close every received descriptor
 * on malformed/truncated messages so error paths cannot leak installed FDs.
 */
static inline int vex_recv_fd(int socket_fd) {
  char marker = 0;
  union {
    struct cmsghdr align;
    unsigned char bytes[CMSG_SPACE(sizeof(int) * 8)];
  } control;
  struct iovec iov = { .iov_base = &marker, .iov_len = sizeof(marker) };
  struct msghdr msg = {
    .msg_iov = &iov,
    .msg_iovlen = 1,
    .msg_control = control.bytes,
    .msg_controllen = sizeof(control.bytes)
  };

  int flags = 0;
#ifdef MSG_CMSG_CLOEXEC
  flags |= MSG_CMSG_CLOEXEC;
#endif

  ssize_t ret;
  do {
    ret = recvmsg(socket_fd, &msg, flags);
  } while (ret < 0 && errno == EINTR);
  if (ret < 0) return -1;

  int received_fd = -1;
  size_t fd_count = 0;
  int malformed = 0;

  for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
       cmsg != NULL; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
    if (cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS)
      continue;
    if (cmsg->cmsg_len < CMSG_LEN(0)) {
      malformed = 1;
      continue;
    }

    size_t payload_len = cmsg->cmsg_len - CMSG_LEN(0);
    if (payload_len % sizeof(int) != 0) {
      malformed = 1;
      continue;
    }

    const unsigned char *data = (const unsigned char *)CMSG_DATA(cmsg);
    for (size_t offset = 0; offset < payload_len; offset += sizeof(int)) {
      int candidate = -1;
      memcpy(&candidate, data + offset, sizeof(candidate));
      if (candidate < 0) {
        malformed = 1;
        continue;
      }
      fd_count++;
      if (received_fd == -1) received_fd = candidate;
      else close(candidate);
    }
  }

  if (ret != (ssize_t)sizeof(marker) || (msg.msg_flags & MSG_CTRUNC) ||
      malformed || fd_count != 1 || received_fd < 0) {
    if (received_fd >= 0) close(received_fd);
    errno = EPROTO;
    return -1;
  }

#ifndef MSG_CMSG_CLOEXEC
  int fd_flags = fcntl(received_fd, F_GETFD);
  if (fd_flags == -1 || fcntl(received_fd, F_SETFD, fd_flags | FD_CLOEXEC) == -1) {
    int saved_errno = errno;
    close(received_fd);
    errno = saved_errno;
    return -1;
  }
#endif
  return received_fd;
}

#endif
