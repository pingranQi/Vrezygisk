#ifndef MONITOR_H
#define MONITOR_H

#include <stdbool.h>
#include <sys/types.h>

void init_monitor();

bool is_arm64_process(pid_t pid);
bool trace_zygote(int pid);

enum rezygiskd_command {
  START = 1,
  STOP = 2,
  EXIT = 3,
  /* Keep existing ARM64 IPC values stable. */
  ZYGOTE64_INJECTED = 4,
  DAEMON64_SET_INFO = 6,
  DAEMON64_SET_ERROR_INFO = 8
};

int send_control_command(enum rezygiskd_command cmd);

#endif /* MONITOR_H */