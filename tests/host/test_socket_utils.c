#include <assert.h>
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

int main(void) {
  test_round_trip();
  test_reject_oversized_inbound_length();
  test_reject_truncated_payload();
  test_reject_oversized_outbound_string();
  puts("test_socket_utils: all tests passed");
  return 0;
}
