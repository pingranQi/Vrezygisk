#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <errno.h>
#include <signal.h>
#include <sys/types.h>
#include <unistd.h>

#include "daemon.h"
#include "monitor.h"

static bool parse_pid(const char *text, pid_t *pid_out) {
  if (text == NULL || *text == '\0') return false;

  /* Decimal only: reject signs, whitespace, and trailing garbage. */
  for (const unsigned char *p = (const unsigned char *)text; *p; ++p) {
    if (*p < '0' || *p > '9') return false;
  }

  errno = 0;
  char *end = NULL;
  long value = strtol(text, &end, 10);
  if (errno == ERANGE || end == text || *end != '\0' ||
      value <= 0 || value > INT_MAX) return false;

  *pid_out = (pid_t)value;
  return true;
}

int main(int argc, char **argv) {
  printf("The ReZygisk Tracer %s\\n\\n", ZKSU_VERSION);

  if (argc == 2 && strcmp(argv[1], "monitor") == 0) {
    init_monitor();
    return 0;
  } else if ((argc == 3 || argc == 4) && strcmp(argv[1], "trace") == 0) {
    pid_t pid;
    if (!parse_pid(argv[2], &pid) || !is_arm64_process(pid)) {
      fprintf(stderr, "[ReZygisk] Refusing invalid or non-ARM64 target PID: %s\\n", argv[2]);
      return 2;
    }

    bool do_restart = false;
    if (argc == 4) {
      if (strcmp(argv[3], "--restart") != 0) {
        fprintf(stderr, "[ReZygisk] Unknown trace option: %s\\n", argv[3]);
        return 2;
      }
      do_restart = true;
    }

    /* Validate the target completely before issuing a daemon restart. */
    if (do_restart) rezygiskd_zygote_restart();

    if (!trace_zygote((int)pid)) {
      /* Keep the existing failure policy; PID has been strictly validated. */
      kill(pid, SIGKILL);
      return 1;
    }
    return 0;
  } else if (argc == 3 && strcmp(argv[1], "ctl") == 0) {
    enum rezygiskd_command command;

    if (strcmp(argv[2], "start") == 0) command = START;
    else if (strcmp(argv[2], "stop") == 0) command = STOP;
    else if (strcmp(argv[2], "exit") == 0) command = EXIT;
    else {
      printf("[ReZygisk]: Usage: %s ctl <start|stop|exit>\\n", argv[0]);
      return 1;
    }

    if (send_control_command(command) == -1) {
      printf("[ReZygisk]: Failed to send the command, is the daemon running?\\n");
      return 1;
    }

    printf("[ReZygisk]: command sent\\n");
    return 0;
  } else if (argc == 2 && strcmp(argv[1], "version") == 0) {
    /* INFO: Noop */
    return 0;
  } else if (argc == 2 && strcmp(argv[1], "info") == 0) {
    /* Zero-init so daemon connection/read failures cannot expose garbage. */
    struct rezygisk_info info = { 0 };
    rezygiskd_get_info(&info);

    printf("Daemon process PID: %d\\n", info.pid);

    switch (info.root_impl) {
      case ROOT_IMPL_NONE:
        printf("Root implementation: none\\n");
        break;
      case ROOT_IMPL_APATCH:
        printf("Root implementation: APatch\\n");
        break;
      case ROOT_IMPL_KERNELSU:
        printf("Root implementation: KernelSU\\n");
        break;
      case ROOT_IMPL_MAGISK:
        printf("Root implementation: Magisk\\n");
        break;
      default:
        printf("Root implementation: unknown\\n");
        break;
    }

    if (info.modules.modules_count != 0 && info.modules.modules != NULL) {
      printf("Modules: %zu\\n", info.modules.modules_count);
      for (size_t i = 0; i < info.modules.modules_count; i++) {
        if (info.modules.modules[i] != NULL)
          printf(" - %s\\n", info.modules.modules[i]);
      }
    } else {
      printf("Modules: N/A\\n");
    }

    free_rezygisk_info(&info);
    return 0;
  } else {
    printf(
      "Available commands:\\n"
      " - monitor\\n"
      " - trace <pid> [--restart]\\n"
      " - ctl <start|stop|exit>\\n"
      " - version: Shows the version of ReZygisk.\\n"
      " - info: Shows information about the created daemon/injection.\\n"
      "\\n"
      "<...>: Obligatory\\n"
      "[...]: Optional\\n");
    return 1;
  }
}
