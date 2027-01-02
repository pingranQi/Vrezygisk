/* /data/adb/modules/rezygisk/zygiskd/src/command_exec.c */
#include "command_exec.h"

#include <errno.h>
#include <sys/wait.h>
#include <unistd.h>

bool read_command_output(int read_fd, pid_t child_pid,
                         char *buffer, size_t capacity) {
  if (read_fd < 0 || child_pid <= 0 || buffer == NULL || capacity == 0) {
    if (read_fd >= 0) close(read_fd);
    errno = EINVAL;
    return false;
  }

  size_t used = 0;
  bool read_ok = true;
  int read_error = 0;
  char discard[512];

  for (;;) {
    bool keep_output = used < capacity - 1;
    void *destination = keep_output ? (void *)(buffer + used) : (void *)discard;
    size_t available = keep_output ? capacity - 1 - used : sizeof(discard);

    ssize_t count = read(read_fd, destination, available);
    if (count > 0) {
      if (keep_output) used += (size_t)count;
      continue;
    }
    if (count == 0) break;
    if (errno == EINTR) continue;

    read_ok = false;
    read_error = errno;
    break;
  }

  /* Preserve exec_command's historical line-oriented output contract. */
  while (used > 0 && (buffer[used - 1] == '\n' || buffer[used - 1] == '\r'))
    --used;
  buffer[used] = '\0';

  int close_result = close(read_fd);
  int close_error = errno;

  int status = 0;
  pid_t waited;
  do {
    waited = waitpid(child_pid, &status, 0);
  } while (waited == -1 && errno == EINTR);

  if (!read_ok) {
    errno = read_error;
    return false;
  }
  if (close_result == -1) {
    errno = close_error;
    return false;
  }
  if (waited != child_pid) return false;
  if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    errno = EIO;
    return false;
  }

  return true;
}
