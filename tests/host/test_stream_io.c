#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../../zygiskd/src/stream_io.h"

#define TEST_SIZE (1024u * 1024u)

struct transfer {
  int fd;
  unsigned char *data;
  size_t size;
};

static void *write_one_byte_at_a_time(void *opaque) {
  struct transfer *transfer = opaque;
  for (size_t i = 0; i < transfer->size; i++) {
    ssize_t n;
    do {
      n = write(transfer->fd, transfer->data + i, 1);
    } while (n == -1 && errno == EINTR);
    assert(n == 1);
  }
  close(transfer->fd);
  return NULL;
}

static void *read_all(void *opaque) {
  struct transfer *transfer = opaque;
  size_t done = 0;
  while (done < transfer->size) {
    ssize_t n = read(transfer->fd, transfer->data + done, transfer->size - done);
    if (n == -1 && errno == EINTR) continue;
    assert(n > 0);
    done += (size_t)n;
  }
  return NULL;
}

int main(void) {
  int sockets[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);

  unsigned char fragmented[257];
  unsigned char received[257] = { 0 };
  for (size_t i = 0; i < sizeof(fragmented); i++)
    fragmented[i] = (unsigned char)(i ^ 0xA5u);

  struct transfer writer = {
    .fd = sockets[0],
    .data = fragmented,
    .size = sizeof(fragmented)
  };
  pthread_t thread;
  assert(pthread_create(&thread, NULL, write_one_byte_at_a_time, &writer) == 0);
  assert(rzd_read_full(sockets[1], received, sizeof(received)) == (ssize_t)sizeof(received));
  assert(memcmp(fragmented, received, sizeof(fragmented)) == 0);
  close(sockets[1]);
  assert(pthread_join(thread, NULL) == 0);

  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
  assert(write(sockets[0], "xy", 2) == 2);
  close(sockets[0]);
  char short_read[4];
  assert(rzd_read_full(sockets[1], short_read, sizeof(short_read)) == 2);
  close(sockets[1]);

  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
  unsigned char *source = malloc(TEST_SIZE);
  unsigned char *sink = malloc(TEST_SIZE);
  assert(source != NULL && sink != NULL);
  for (size_t i = 0; i < TEST_SIZE; i++)
    source[i] = (unsigned char)((i * 37u) & 0xFFu);

  struct transfer reader = {
    .fd = sockets[1],
    .data = sink,
    .size = TEST_SIZE
  };
  assert(pthread_create(&thread, NULL, read_all, &reader) == 0);
  assert(rzd_write_full(sockets[0], source, TEST_SIZE) == (ssize_t)TEST_SIZE);
  close(sockets[0]);
  assert(pthread_join(thread, NULL) == 0);
  assert(memcmp(source, sink, TEST_SIZE) == 0);
  close(sockets[1]);
  free(source);
  free(sink);

  assert(rzd_read_full(-1, received, 0) == 0);
  assert(rzd_write_full(-1, fragmented, 0) == 0);

  puts("zygiskd stream I/O tests passed");
  return 0;
}
