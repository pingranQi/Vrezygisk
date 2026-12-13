#include <stdio.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

#include "daemon.h"
#include "monitor.h"
#include "pidfd_utils.h"

int main(int argc, char **argv) {
  printf("The ReZygisk Tracer %s\n\n", ZKSU_VERSION);

  if (argc >= 2 && strcmp(argv[1], "monitor") == 0) {
    init_monitor();

    return 0;
  } else if (argc >= 3 && strcmp(argv[1], "trace") == 0) {
      bool do_restart = false;
      bool has_expected_starttime = false;
      unsigned long long expected_starttime = 0;
      for (int i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--restart") == 0) {
          do_restart = true;
        } else if (strcmp(argv[i], "--starttime") == 0 && i + 1 < argc) {
          if (has_expected_starttime || argv[i + 1][0] < '0' || argv[i + 1][0] > '9') {
            fprintf(stderr, "[ReZygisk] Refusing invalid target starttime\n");
            return 2;
          }
          errno = 0;
          char *starttime_end = NULL;
          unsigned long long parsed = strtoull(argv[++i], &starttime_end, 10);
          if (errno != 0 || starttime_end == argv[i] || *starttime_end != '\0' || parsed == 0) {
            fprintf(stderr, "[ReZygisk] Refusing invalid target starttime\n");
            return 2;
          }
          expected_starttime = parsed;
          has_expected_starttime = true;
        } else {
          fprintf(stderr, "[ReZygisk] Unknown trace option: %s\n", argv[i]);
          return 2;
        }
      }

      errno = 0;
      char *pid_end = NULL;
      long pid = strtol(argv[2], &pid_end, 10);
      if (errno != 0 || pid_end == argv[2] || *pid_end != '\0' ||
          pid <= 0 || pid > INT_MAX) {
        fprintf(stderr, "[ReZygisk] Refusing invalid target PID: %s\n", argv[2]);
        return 2;
      }

      unsigned long long target_starttime = 0;
      if (!rz_read_proc_starttime((pid_t)pid, &target_starttime)) {
        fprintf(stderr, "[ReZygisk] Cannot capture target PID identity: %s\n", strerror(errno));
        return 2;
      }
      if (has_expected_starttime && target_starttime != expected_starttime) {
        fprintf(stderr, "[ReZygisk] Target PID identity changed before tracing: %s\n", argv[2]);
        return 2;
      }
      if (!is_arm64_process((pid_t)pid)) {
        fprintf(stderr, "[ReZygisk] Refusing non-ARM64 target PID: %s\n", argv[2]);
        return 2;
      }
      unsigned long long verified_starttime = 0;
      if (!rz_read_proc_starttime((pid_t)pid, &verified_starttime) ||
          verified_starttime != target_starttime) {
        fprintf(stderr, "[ReZygisk] Target PID changed during validation: %s\n", argv[2]);
        return 2;
      }

      if (do_restart) rezygiskd_zygote_restart();

      if (!trace_zygote((int)pid, target_starttime)) {
        if (!rz_pidfd_signal_checked((pid_t)pid, target_starttime, SIGKILL)) {
          LOGW("pidfd signal failed for target %d; refusing unsafe PID-based fallback: %s",
               (int)pid, strerror(errno));
        }
        return 1;
      }

      return 0;
  } else if (argc >= 3 && strcmp(argv[1], "ctl") == 0) {
    enum rezygiskd_command command;

    if (strcmp(argv[2], "start") == 0) command = START;
    else if (strcmp(argv[2], "stop") == 0) command = STOP;
    else if (strcmp(argv[2], "exit") == 0) command = EXIT;
    else {
      printf("[ReZygisk]: Usage: %s ctl <start|stop|exit>\n", argv[0]);

      return 1;
    }

    if (send_control_command(command) == -1) {
      printf("[ReZygisk]: Failed to send the command, is the daemon running?\n");

      return 1;
    }

    printf("[ReZygisk]: command sent\n");

    return 0;
  } else if (argc >= 2 && strcmp(argv[1], "version") == 0) {
    /* INFO: Noop*/

    return 0;
  } else if (argc >= 2 && strcmp(argv[1], "info") == 0) {
    struct rezygisk_info info;
    rezygiskd_get_info(&info);

    printf("Daemon process PID: %d\n", info.pid);

    switch (info.root_impl) {
      case ROOT_IMPL_NONE: {
        printf("Root implementation: none\n");

        break;
      }
      case ROOT_IMPL_APATCH: {
        printf("Root implementation: APatch\n");

        break;
      }
      case ROOT_IMPL_KERNELSU: {
        printf("Root implementation: KernelSU\n");

        break;
      }
      case ROOT_IMPL_MAGISK: {
        printf("Root implementation: Magisk\n");

        break;
      }
    }

    if (info.modules.modules_count != 0) {
      printf("Modules: %zu\n", info.modules.modules_count);

      for (size_t i = 0; i < info.modules.modules_count; i++) {
        printf(" - %s\n", info.modules.modules[i]);
      }
    } else {
      printf("Modules: N/A\n");
    }

    free_rezygisk_info(&info);

    return 0;
  } else {
    printf(
      "Available commands:\n"
      " - monitor\n"
      " - trace <pid> [--restart]\n"
      " - ctl <start|stop|exit>\n"
      " - version: Shows the version of ReZygisk.\n"
      " - info: Shows information about the created daemon/injection.\n"
      "\n"
      "<...>: Obligatory\n"
      "[...]: Optional\n");

    return 1;
  }
}
