/* /data/adb/modules/rezygisk/zygiskd/src/command_exec.h */
#ifndef REZYGISK_COMMAND_EXEC_H
#define REZYGISK_COMMAND_EXEC_H

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

/*
 * Drain a child process' stdout pipe, retain at most capacity - 1 bytes,
 * close the descriptor, and reap child_pid.
 * The function takes ownership of read_fd.
 */
bool read_command_output(int read_fd, pid_t child_pid,
                         char *buffer, size_t capacity);

bool exec_command(char *restrict buffer, size_t capacity,
                  const char *restrict file, const char *const argv[]);

#endif /* REZYGISK_COMMAND_EXEC_H */
