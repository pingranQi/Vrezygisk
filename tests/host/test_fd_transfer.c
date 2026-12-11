#include <assert.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/socket.h>

#include "../../zygiskd/src/fd_transfer.h"

int main(void) {
  int sockets[2];
  int pipefd[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
  assert(pipe(pipefd) == 0);

  assert(vex_send_fd(sockets[0], pipefd[0]) == 0);
  int received = vex_recv_fd(sockets[1]);
  assert(received >= 0);

  int flags = fcntl(received, F_GETFD);
  assert(flags >= 0 && (flags & FD_CLOEXEC) != 0);

  const char value = 'V';
  char result = 0;
  assert(write(pipefd[1], &value, 1) == 1);
  assert(read(received, &result, 1) == 1);
  assert(result == value);

  close(received);
  close(pipefd[0]);
  close(pipefd[1]);
  close(sockets[0]);
  close(sockets[1]);
  return 0;
}
