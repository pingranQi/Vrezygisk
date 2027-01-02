/* /data/adb/modules/rezygisk/tests/host/test_command_exec.c */
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "command_exec.h"

static pid_t spawn_writer(int fd, size_t bytes, int exit_code) {
  pid_t child = fork();
  assert(child >= 0);
  if (child == 0) {
    char chunk[4096];
    memset(chunk, 'x', sizeof(chunk));
    size_t written = 0;
    while (written < bytes) {
      size_t remaining = bytes - written;
      size_t amount = remaining < sizeof(chunk) ? remaining : sizeof(chunk);
      ssize_t count = write(fd, chunk, amount);
      if (count < 0 && errno == EINTR) continue;
      if (count <= 0) _exit(126);
      written += (size_t)count;
    }
    close(fd);
    _exit(exit_code);
  }
  return child;
}

static void test_drains_large_output_and_bounds_buffer(void) {
  int pipe_fds[2];
  assert(pipe(pipe_fds) == 0);

  pid_t child = spawn_writer(pipe_fds[1], 256 * 1024, 0);
  close(pipe_fds[1]);

  char output[16];
  assert(read_command_output(pipe_fds[0], child, output, sizeof(output)));
  assert(strlen(output) == sizeof(output) - 1);
  for (size_t i = 0; i < sizeof(output) - 1; ++i)
    assert(output[i] == 'x');
  assert(output[sizeof(output) - 1] == '\0');
}

static void test_accepts_empty_output(void) {
  int pipe_fds[2];
  assert(pipe(pipe_fds) == 0);

  pid_t child = spawn_writer(pipe_fds[1], 0, 0);
  close(pipe_fds[1]);

  char output[8] = "stale";
  assert(read_command_output(pipe_fds[0], child, output, sizeof(output)));
  assert(output[0] == '\0');
}

static pid_t spawn_text_writer(int fd, const char *text) {
  pid_t child = fork();
  assert(child >= 0);
  if (child == 0) {
    size_t length = strlen(text);
    size_t written = 0;
    while (written < length) {
      ssize_t count = write(fd, text + written, length - written);
      if (count < 0 && errno == EINTR) continue;
      if (count <= 0) _exit(126);
      written += (size_t)count;
    }
    close(fd);
    _exit(0);
  }
  return child;
}

static void test_trims_trailing_line_endings(void) {
  int pipe_fds[2];
  assert(pipe(pipe_fds) == 0);

  pid_t child = spawn_text_writer(pipe_fds[1], "value=com.example.manager\r\n");
  close(pipe_fds[1]);

  char output[64];
  assert(read_command_output(pipe_fds[0], child, output, sizeof(output)));
  assert(strcmp(output, "value=com.example.manager") == 0);
}

static void test_rejects_nonzero_child_exit(void) {
  int pipe_fds[2];
  assert(pipe(pipe_fds) == 0);

  pid_t child = spawn_writer(pipe_fds[1], 3, 7);
  close(pipe_fds[1]);

  char output[8];
  errno = 0;
  assert(!read_command_output(pipe_fds[0], child, output, sizeof(output)));
  assert(errno == EIO);
  assert(strcmp(output, "xxx") == 0);
}

static void test_exec_command_captures_output_and_checks_exit(void) {
  char output[64];
  const char *const success_argv[] = {
    "sh", "-c", "printf 'command-output\\r\\n'; exit 0", NULL
  };
  assert(exec_command(output, sizeof(output), "/bin/sh", success_argv));
  assert(strcmp(output, "command-output") == 0);

  const char *const failure_argv[] = {
    "sh", "-c", "printf 'partial-output'; exit 9", NULL
  };
  errno = 0;
  assert(!exec_command(output, sizeof(output), "/bin/sh", failure_argv));
  assert(errno == EIO);
  assert(strcmp(output, "partial-output") == 0);
}

int main(void) {
  test_drains_large_output_and_bounds_buffer();
  test_accepts_empty_output();
  test_trims_trailing_line_endings();
  test_rejects_nonzero_child_exit();
  test_exec_command_captures_output_and_checks_exit();
  puts("test_command_exec: all tests passed");
  return 0;
}
