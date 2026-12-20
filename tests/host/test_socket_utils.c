#include <assert.h>
#include <fcntl.h>
#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "socket_utils.h"

int __android_log_print(int priority, const char *tag, const char *format, ...) {
  (void)priority;
  (void)tag;
  (void)format;
  return 0;
}

static void test_round_trip(void) {
  int pair[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);

  assert(write_string(pair[0], "hello") == 5);
  char *value = read_string(pair[1]);
  assert(value != NULL);
  assert(strcmp(value, "hello") == 0);

  free(value);
  close(pair[0]);
  close(pair[1]);
}

static void test_fd_transfer_is_close_on_exec(void) {
  int sockets[2];
  int pipe_fds[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
  assert(pipe(pipe_fds) == 0);

  assert(write_fd(sockets[0], pipe_fds[1]) == 1);
  int received = read_fd(sockets[1]);
  assert(received >= 0);

  int descriptor_flags = fcntl(received, F_GETFD);
  assert(descriptor_flags >= 0);
  assert((descriptor_flags & FD_CLOEXEC) != 0);

  assert(write(received, "x", 1) == 1);
  char value = 0;
  assert(read(pipe_fds[0], &value, 1) == 1);
  assert(value == 'x');

  close(received);
  close(pipe_fds[0]);
  close(pipe_fds[1]);
  close(sockets[0]);
  close(sockets[1]);
}

static void test_fd_send_to_closed_peer_does_not_raise_sigpipe(void) {
  int sockets[2];
  int pipe_fds[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
  assert(pipe(pipe_fds) == 0);

  close(sockets[1]);
  assert(write_fd(sockets[0], pipe_fds[1]) == -1);

  close(pipe_fds[0]);
  close(pipe_fds[1]);
  close(sockets[0]);
}

static void test_reject_fd_message_without_descriptor(void) {
  int sockets[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);

  char payload = 0;
  assert(write(sockets[0], &payload, sizeof(payload)) == (ssize_t)sizeof(payload));
  assert(read_fd(sockets[1]) == -1);

  close(sockets[0]);
  close(sockets[1]);
}

static void test_reject_oversized_inbound_length(void) {
  int pair[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);

  size_t length = (1u << 20) + 1u;
  assert(write(pair[0], &length, sizeof(length)) == (ssize_t)sizeof(length));

  char *value = read_string(pair[1]);
  assert(value == NULL);

  close(pair[0]);
  close(pair[1]);
}

static void test_reject_truncated_payload(void) {
  int pair[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);

  size_t length = 4;
  assert(write(pair[0], &length, sizeof(length)) == (ssize_t)sizeof(length));
  assert(write(pair[0], "ab", 2) == 2);
  shutdown(pair[0], SHUT_WR);

  char *value = read_string(pair[1]);
  assert(value == NULL);

  close(pair[0]);
  close(pair[1]);
}

static void test_reject_null_outbound_string(void) {
  int pair[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
  assert(write_string(pair[0], NULL) == -1);
  close(pair[0]);
  close(pair[1]);
}

static void test_reject_oversized_outbound_string(void) {
  int pair[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);

  size_t length = (1u << 20) + 1u;
  char *value = malloc(length + 1u);
  assert(value != NULL);
  memset(value, 'x', length);
  value[length] = '\0';

  assert(write_string(pair[0], value) == -1);

  free(value);
  close(pair[0]);
  close(pair[1]);
}


static size_t count_open_fds(void) {
  DIR *dir = opendir("/proc/self/fd");
  assert(dir != NULL);
  size_t count = 0;
  struct dirent *entry;
  while ((entry = readdir(dir)) != NULL) {
    if (strcmp(entry->d_name, ".") != 0 && strcmp(entry->d_name, "..") != 0)
      count++;
  }
  closedir(dir);
  return count;
}

static void test_reject_multiple_received_descriptors_without_leak(void) {
  int sockets[2];
  int pipes[2][2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
  assert(pipe(pipes[0]) == 0);
  assert(pipe(pipes[1]) == 0);

  char payload = 0;
  char control[CMSG_SPACE(sizeof(int) * 2)] = { 0 };
  struct iovec iov = { .iov_base = &payload, .iov_len = sizeof(payload) };
  struct msghdr msg = {
    .msg_iov = &iov, .msg_iovlen = 1,
    .msg_control = control, .msg_controllen = sizeof(control)
  };
  struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
  assert(cmsg != NULL);
  cmsg->cmsg_level = SOL_SOCKET;
  cmsg->cmsg_type = SCM_RIGHTS;
  cmsg->cmsg_len = CMSG_LEN(sizeof(int) * 2);
  int sent[2] = { pipes[0][1], pipes[1][1] };
  memcpy(CMSG_DATA(cmsg), sent, sizeof(sent));
  assert(sendmsg(sockets[0], &msg, 0) == 1);

  size_t before = count_open_fds();
  assert(read_fd(sockets[1]) == -1);
  size_t after = count_open_fds();
  assert(after == before);

  close(pipes[0][0]); close(pipes[0][1]);
  close(pipes[1][0]); close(pipes[1][1]);
  close(sockets[0]); close(sockets[1]);
}

int main(void) {
  test_round_trip();
  test_fd_transfer_is_close_on_exec();
  test_fd_send_to_closed_peer_does_not_raise_sigpipe();
  test_reject_fd_message_without_descriptor();
  test_reject_multiple_received_descriptors_without_leak();
  test_reject_oversized_inbound_length();
  test_reject_truncated_payload();
  test_reject_oversized_outbound_string();
  test_reject_null_outbound_string();
  puts("test_socket_utils: all tests passed");
  return 0;
}
