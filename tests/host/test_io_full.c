#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../../zygiskd/src/io_full.h"

int main(void) {
  int pair[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);

  const char payload[] = "partial-io-frame";
  pid_t child = fork();
  assert(child >= 0);
  if (child == 0) {
    close(pair[0]);
    for (size_t i = 0; i < sizeof(payload); ++i)
      assert(vex_write_full(pair[1], payload + i, 1) == 0);
    close(pair[1]);
    _exit(0);
  }

  close(pair[1]);
  char received[sizeof(payload)] = {0};
  assert(vex_read_full(pair[0], received, sizeof(received)) == 0);
  assert(memcmp(received, payload, sizeof(payload)) == 0);
  close(pair[0]);

  int status = 0;
  assert(waitpid(child, &status, 0) == child);
  assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);

  int pipefd[2];
  assert(pipe(pipefd) == 0);
  close(pipefd[1]);
  char byte = 0;
  errno = 0;
  assert(vex_read_full(pipefd[0], &byte, 1) == -1);
  assert(errno == ECONNRESET);
  close(pipefd[0]);
  return 0;
}
