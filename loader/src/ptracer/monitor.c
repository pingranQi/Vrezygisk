#include <stdlib.h>
#include <dirent.h>
#include <limits.h>
#include <inttypes.h>
#include <signal.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>

#include <unistd.h>
#include <sys/epoll.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>

#include "daemon.h"
#include "socket_utils.h"
#include "utils.h"

#include "monitor.h"
#include "monitor_event_loop.h"
#include "monitor_state.h"
#include "tracee_tracker.h"
#include "waitpid_retry.h"
#include "zygote_targets.h"

#define SOCKET_NAME "init_monitor"
#define QUIESCENCE_SECONDS 8
#define IDLE_DETACH_DISABLE_MARKER "/data/adb/rezygisk/disable_idle_detach"

#ifndef __NR_pidfd_open
  /* pidfd_open(2), Linux 5.3+. Runtime probing keeps older kernels supported. */
  #define __NR_pidfd_open 434
#endif

#define STOPPED_WITH(sig, event) (WIFSTOPPED(sigchld_status) && (sigchld_status >> 8 == ((sig) | ((event) << 8))))

static bool update_status(const char *message);

/*
 * Write status files through a sibling temporary file. A direct fopen("w")
 * truncates module.prop before the new description is complete; a monitor
 * restart or power loss at that point leaves the root manager showing
 * "Unknown" and discards the previous status.
 */
static FILE *open_status_file(const char *path, char *tmp, size_t tmp_size) {
  int n = snprintf(tmp, tmp_size, "%s.tmp", path);
  if (n < 0 || (size_t)n >= tmp_size) {
    errno = ENAMETOOLONG;
    return NULL;
  }

  int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
  if (fd == -1) return NULL;

  FILE *file = fdopen(fd, "w");
  if (file == NULL) {
    int saved_errno = errno;
    close(fd);
    unlink(tmp);
    errno = saved_errno;
    return NULL;
  }
  return file;
}

static bool commit_status_file(FILE *file, const char *tmp, const char *path) {
  bool ok = fflush(file) == 0;
  if (ok && fsync(fileno(file)) == -1) ok = false;
  if (fclose(file) == EOF) ok = false;
  if (ok && rename(tmp, path) == -1) ok = false;
  if (!ok) {
    int saved_errno = errno;
    unlink(tmp);
    errno = saved_errno;
    PLOGE("failed to commit status file");
  }
  return ok;
}

const char *monitor_stop_reason = NULL;

struct environment_information {
  char *root_impl;
  char **modules;
  uint32_t modules_len;
};

static struct environment_information environment_information64;
static struct environment_information environment_information32;

enum ptracer_tracing_state tracing_state = TRACING;

/* Idle detach is opportunistic; every unsupported/error path keeps init traced. */
static bool idle_detach_enabled = false;
static bool detach_to_idle = false;
static int quiescence_timer_fd = -1;
static bool quiescence_timer_registered = false;

struct rezygiskd_status {
  bool supported;
  bool zygote_injected;
  bool daemon_running;
  pid_t daemon_pid;
  char *daemon_info;
  char *daemon_error_info;
  pid_t zygote_pid;
  int zygote_pidfd;
  bool zygote_pidfd_registered;
};

struct rezygiskd_status status64 = {
  .supported = false,
  .zygote_injected = false,
  .daemon_running = false,
  .daemon_pid = -1,
  .daemon_info = NULL,
  .daemon_error_info = NULL,
  .zygote_pid = -1,
  .zygote_pidfd = -1,
  .zygote_pidfd_registered = false
};
struct rezygiskd_status status32 = {
  .supported = false,
  .zygote_injected = false,
  .daemon_running = false,
  .daemon_pid = -1,
  .daemon_info = NULL,
  .daemon_error_info = NULL,
  .zygote_pid = -1,
  .zygote_pidfd = -1,
  .zygote_pidfd_registered = false
};

static struct monitor_event_loop monitor_events = {
  .epoll_fd = -1,
  .wake_fd = -1
};

static bool monitor_events_init(void) {
  if (monitor_event_loop_init(&monitor_events) == -1) {
    PLOGE("monitor_event_loop_init");
    return false;
  }
  return true;
}

static bool monitor_events_register_event(monitor_event_callback_t callback,
                                          int fd, uint32_t events) {
  if (monitor_event_loop_register(&monitor_events, callback, fd, events) == -1) {
    PLOGE("monitor_event_loop_register fd=%d", fd);
    return false;
  }
  return true;
}

static void monitor_events_stop(void) {
  monitor_event_loop_stop(&monitor_events);
}

static void monitor_events_destroy(void) {
  monitor_event_loop_destroy(&monitor_events);
}

static void monitor_events_loop(void) {
  if (monitor_event_loop_run(&monitor_events) == -1)
    PLOGE("monitor_event_loop_run");
  monitor_events_destroy();
}

static int monitor_sock_fd = -1;

static int sys_pidfd_open(pid_t pid) {
  return (int)syscall(__NR_pidfd_open, pid, 0U);
}

static void unregister_zygote_pidfd(struct rezygiskd_status *status) {
  if (status->zygote_pidfd < 0 || !status->zygote_pidfd_registered) return;

  if (monitor_events.epoll_fd >= 0 &&
      monitor_event_loop_unregister(&monitor_events, status->zygote_pidfd) == -1 &&
      errno != ENOENT && errno != EBADF) {
    PLOGE("unregister zygote pidfd %d", status->zygote_pidfd);
  }
  status->zygote_pidfd_registered = false;
}

static void close_zygote_pidfd(struct rezygiskd_status *status) {
  if (status->zygote_pidfd < 0) return;
  unregister_zygote_pidfd(status);
  close(status->zygote_pidfd);
  status->zygote_pidfd = -1;
}

static void unregister_zygote_pidfds(void) {
  unregister_zygote_pidfd(&status64);
  unregister_zygote_pidfd(&status32);
}

static void close_zygote_pidfds(void) {
  close_zygote_pidfd(&status64);
  close_zygote_pidfd(&status32);
  status64.zygote_pid = -1;
  status32.zygote_pid = -1;
  status64.zygote_injected = false;
  status32.zygote_injected = false;
}

static void record_zygote_process(struct rezygiskd_status *status, pid_t pid) {
  close_zygote_pidfd(status);
  status->zygote_pid = pid;
  status->zygote_injected = false;
  status->zygote_pidfd = sys_pidfd_open(pid);
  if (status->zygote_pidfd == -1) {
    LOGW("pidfd_open zygote %d failed: %s; idle detach unavailable for this zygote", pid, strerror(errno));
  }
}

/* pidfd becomes readable after process exit. Treat poll errors as not safe. */
static bool zygote_pidfd_is_alive(int pidfd) {
  struct pollfd pfd = { .fd = pidfd, .events = POLLIN };
  int result;
  do {
    result = poll(&pfd, 1, 0);
  } while (result == -1 && errno == EINTR);

  if (result == -1) {
    PLOGE("poll zygote pidfd");
    return false;
  }
  if (result == 0) return true;
  return (pfd.revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) == 0;
}

static void disarm_quiescence_timer(void) {
  if (quiescence_timer_fd < 0) return;
  const struct itimerspec disarmed = { 0 };
  if (timerfd_settime(quiescence_timer_fd, 0, &disarmed, NULL) == -1)
    PLOGE("disarm quiescence timer");
}

static void arm_quiescence_timer(void) {
  if (!idle_detach_enabled || quiescence_timer_fd < 0 ||
      tracing_state != TRACING) return;

  const struct itimerspec timer = {
    .it_interval = { .tv_sec = 0, .tv_nsec = 0 },
    .it_value = { .tv_sec = QUIESCENCE_SECONDS, .tv_nsec = 0 }
  };
  if (timerfd_settime(quiescence_timer_fd, 0, &timer, NULL) == -1)
    PLOGE("arm quiescence timer");
}

static void zygote_death_callback(void);

static void close_quiescence_timer(void) {
  if (quiescence_timer_fd < 0) return;
  disarm_quiescence_timer();
  if (quiescence_timer_registered && monitor_events.epoll_fd >= 0) {
    if (monitor_event_loop_unregister(&monitor_events, quiescence_timer_fd) == -1 &&
        errno != ENOENT && errno != EBADF)
      PLOGE("unregister quiescence timer");
  }
  quiescence_timer_registered = false;
  close(quiescence_timer_fd);
  quiescence_timer_fd = -1;
}

/*
 * Called only after init reports PTRACE_EVENT_STOP for our PTRACE_INTERRUPT.
 * Register every zygote pidfd before detaching init, so a death racing the
 * detach remains queued in epoll. Any failure rolls back the registrations.
 */
static bool enter_idle_state(void) {
  if (!idle_detach_enabled || tracing_state != TRACING) return false;
  if (!status64.supported && !status32.supported) return false;

  struct rezygiskd_status *statuses[2] = { &status64, &status32 };
  unsigned int watched = 0;
  for (size_t i = 0; i < 2; ++i) {
    struct rezygiskd_status *status = statuses[i];
    if (!status->supported) continue;
    if (!status->zygote_injected || status->zygote_pid <= 0 ||
        status->zygote_pidfd < 0) {
      LOGI("Idle transition postponed: zygote%s is not ready for pidfd watch",
           i == 0 ? "64" : "32");
      goto rollback;
    }
    if (!zygote_pidfd_is_alive(status->zygote_pidfd)) {
      LOGI("Idle transition postponed: zygote%s already exited",
           i == 0 ? "64" : "32");
      close_zygote_pidfd(status);
      status->zygote_pid = -1;
      status->zygote_injected = false;
      goto rollback;
    }
    if (monitor_event_loop_register(&monitor_events, zygote_death_callback,
                                    status->zygote_pidfd, EPOLLIN) == -1) {
      PLOGE("register zygote%s pidfd", i == 0 ? "64" : "32");
      goto rollback;
    }
    status->zygote_pidfd_registered = true;
    ++watched;
  }

  if (watched == 0) goto rollback;

  if (ptrace(PTRACE_DETACH, 1, 0, 0) == -1) {
    PLOGE("PTRACE_DETACH init for idle");
    goto rollback;
  }

  tracing_state = monitor_state_transition(tracing_state, MONITOR_STATE_IDLE_ENTER);
  LOGI("Detached from init while idle; watching %u zygote pidfd(s)", watched);
  update_status(NULL);
  return true;

rollback:
  unregister_zygote_pidfds();
  return false;
}

static void zygote_death_callback(void) {
  if (tracing_state != IDLE) return;

  LOGI("Zygote exited while idle; re-attaching to init");
  close_zygote_pidfds();

  if (ptrace(PTRACE_SEIZE, 1, 0, PTRACE_O_TRACEFORK) == -1) {
    PLOGE("PTRACE_SEIZE init after zygote exit");
    tracing_state = STOPPED;
    monitor_stop_reason = "failed to re-attach to init after zygote exit";
    update_status(NULL);
    return;
  }

  if (ptrace(PTRACE_INTERRUPT, 1, 0, 0) == -1) {
    /*
     * PTRACE_SEIZE already installed TRACEFORK. If INTERRUPT itself fails,
     * keep the attachment and continue tracing rather than claim STOPPED or
     * attempt PTRACE_DETACH on a running tracee (which is not a valid detach).
     */
    PLOGE("PTRACE_INTERRUPT init after zygote exit");
    LOGW("Keeping init attached; fork tracing remains active");
  }

  tracing_state = monitor_state_transition(tracing_state, MONITOR_STATE_IDLE_RECOVER);
  status64.zygote_injected = false;
  status32.zygote_injected = false;
  monitor_stop_reason = NULL;
  LOGI("Init tracing restored; waiting for the replacement zygote");
  update_status(NULL);
}

static void quiescence_timer_callback(void) {
  if (quiescence_timer_fd < 0) return;

  uint64_t expirations;
  for (;;) {
    ssize_t n = read(quiescence_timer_fd, &expirations, sizeof(expirations));
    if (n == (ssize_t)sizeof(expirations)) continue;
    if (n == -1 && errno == EINTR) continue;
    if (n == -1 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
    if (n == 0) break;
    if (n == -1) PLOGE("read quiescence timerfd");
    else LOGE("short read from quiescence timerfd: %zd", n);
    break;
  }

  if (!idle_detach_enabled || tracing_state != TRACING || detach_to_idle)
    return;
  if ((!status64.supported && !status32.supported) ||
      (status64.supported && (!status64.zygote_injected ||
       status64.zygote_pid <= 0 || status64.zygote_pidfd < 0)) ||
      (status32.supported && (!status32.zygote_injected ||
       status32.zygote_pid <= 0 || status32.zygote_pidfd < 0))) {
    return;
  }

  LOGI("System quiescent for %d seconds; requesting init detach",
       QUIESCENCE_SECONDS);
  detach_to_idle = true;
  if (ptrace(PTRACE_INTERRUPT, 1, 0, 0) == -1) {
    PLOGE("PTRACE_INTERRUPT init for idle transition");
    detach_to_idle = false;
    arm_quiescence_timer();
  }
}

static bool setup_idle_detach(void) {
  if (access(IDLE_DETACH_DISABLE_MARKER, F_OK) == 0) {
    LOGI("Idle detach disabled by marker %s", IDLE_DETACH_DISABLE_MARKER);
    return false;
  }
  if (errno != ENOENT) {
    LOGW("Cannot check idle detach marker (%s); keeping init attached", strerror(errno));
    return false;
  }

  int probe = sys_pidfd_open(getpid());
  if (probe < 0) {
    LOGW("pidfd_open unsupported (%s); idle detach disabled", strerror(errno));
    return false;
  }
  close(probe);

  quiescence_timer_fd = timerfd_create(CLOCK_MONOTONIC,
                                        TFD_NONBLOCK | TFD_CLOEXEC);
  if (quiescence_timer_fd < 0) {
    PLOGE("timerfd_create; idle detach disabled");
    return false;
  }
  if (!monitor_events_register_event(quiescence_timer_callback,
                                     quiescence_timer_fd, EPOLLIN)) {
    PLOGE("register quiescence timerfd; idle detach disabled");
    close(quiescence_timer_fd);
    quiescence_timer_fd = -1;
    return false;
  }

  quiescence_timer_registered = true;
  idle_detach_enabled = true;
  LOGI("Idle detach enabled (quiescence=%d seconds); create %s to disable",
       QUIESCENCE_SECONDS, IDLE_DETACH_DISABLE_MARKER);
  return true;
}


bool rezygiskd_listener_init() {
  monitor_sock_fd = socket(PF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  if (monitor_sock_fd == -1) {
    PLOGE("socket create");

    return false;
  }

  struct sockaddr_un addr = {
    .sun_family = AF_UNIX,
    .sun_path = { 0 }
  };

  int sun_path_n = snprintf(addr.sun_path, sizeof(addr.sun_path), "%s/%s", rezygiskd_get_path(), SOCKET_NAME);
  if (sun_path_n <= 0 || (size_t)sun_path_n >= sizeof(addr.sun_path)) {
    LOGE("monitor socket path too long");
    close(monitor_sock_fd);
    monitor_sock_fd = -1;
    errno = ENAMETOOLONG;
    return false;
  }
  size_t sun_path_len = (size_t)sun_path_n;

  socklen_t socklen = sizeof(sa_family_t) + sun_path_len;
  if (bind(monitor_sock_fd, (struct sockaddr *)&addr, socklen) == -1) {
    int saved_errno = errno;
    PLOGE("bind socket");
    close(monitor_sock_fd);
    monitor_sock_fd = -1;
    errno = saved_errno;
    return false;
  }

  return true;
}

struct rzd_msg_header {
  uint8_t cmd;
  uint32_t len;
  char data[0];
} __attribute__((packed));

#define LONGEST_ROOT_IMPL_NAME sizeof("KernelSU Next")

struct rzd_info_payload {
  char impl[LONGEST_ROOT_IMPL_NAME];
  uint32_t modules_count;
  char data[0];
} __attribute__((packed));

void rezygiskd_listener_callback() {
  while (1) {
    ssize_t dlen = recv(monitor_sock_fd, NULL, 0, MSG_PEEK | MSG_TRUNC);
    if (dlen == -1) {
      if (errno == EINTR || errno == EWOULDBLOCK) break;

      PLOGE("recv socket size");

      continue;
    }

    if ((size_t)dlen < sizeof(struct rzd_msg_header)) {
      LOGE("Failed to receive header of message, datagram size: %zd", dlen);

      /* INFO: Consume the rest of the datagram to not loop */
      char tmp;
      recv(monitor_sock_fd, &tmp, sizeof(tmp), 0);

      continue;
    }

    struct rzd_msg_header *msg = malloc((size_t)dlen);
    if (msg == NULL) {
      PLOGE("malloc datagram");

      /* INFO: Consume the rest of the datagram to not loop */
      char tmp;
      recv(monitor_sock_fd, &tmp, sizeof(tmp), 0);

      continue;
    }

    ssize_t nread = recv(monitor_sock_fd, msg, (size_t)dlen, 0);
    if (nread == -1) {
      if (errno == EINTR || errno == EWOULDBLOCK) {
        free(msg);

        break;
      }

      PLOGE("recv socket");
      free(msg);

      continue;
    }

    if (nread != dlen) {
      LOGE("Failed to receive full datagram, expected %zd, got %zd", dlen, nread);

      free(msg);

      continue;
    }

    switch (msg->cmd) {
      case START: {
        if (tracing_state == STOPPING) {
          LOGI("Continue tracing init");
          detach_to_idle = false;
          disarm_quiescence_timer();
          tracing_state = monitor_state_transition(tracing_state, MONITOR_STATE_START);
        } else if (tracing_state == STOPPED || tracing_state == IDLE) {
          LOGI("Start tracing init");
          detach_to_idle = false;
          disarm_quiescence_timer();

          /* Keep the captured pidfd: the already-injected zygote may still live. */
          if (ptrace(PTRACE_SEIZE, 1, 0, PTRACE_O_TRACEFORK) == -1) {
            PLOGE("PTRACE_SEIZE init on start");
            update_status("Unable to trace init");
            break;
          }
          unregister_zygote_pidfds();
          tracing_state = monitor_state_transition(tracing_state, MONITOR_STATE_START);
        }

        monitor_stop_reason = NULL;
        update_status(NULL);
        arm_quiescence_timer();
        break;
      }
      case STOP: {
        if (tracing_state == TRACING) {
          LOGI("Stop tracing requested");
          detach_to_idle = false;
          disarm_quiescence_timer();
          tracing_state = monitor_state_transition(tracing_state, MONITOR_STATE_STOP);
          monitor_stop_reason = "user requested";

          if (ptrace(PTRACE_INTERRUPT, 1, 0, 0) == -1)
            PLOGE("PTRACE_INTERRUPT init for stop");
          update_status(NULL);
        } else if (tracing_state == IDLE) {
          LOGI("Stop tracing requested while idle");
          detach_to_idle = false;
          disarm_quiescence_timer();
          unregister_zygote_pidfds();
          tracing_state = monitor_state_transition(tracing_state, MONITOR_STATE_STOP);
          monitor_stop_reason = "user requested";
          update_status(NULL);
        }

        break;
      }
      case EXIT: {
        LOGI("Prepare for exit ...");
        detach_to_idle = false;
        close_zygote_pidfds();
        close_quiescence_timer();
        tracing_state = monitor_state_transition(tracing_state, MONITOR_STATE_EXIT);
        monitor_stop_reason = "user requested";

        update_status(NULL);
        monitor_events_stop();
        break;
      }
      case ZYGOTE64_INJECTED:
      case ZYGOTE32_INJECTED: {
        LOGI("Received Zygote%s injected command", msg->cmd == ZYGOTE64_INJECTED ? "64" : "32");

        struct rezygiskd_status *status = msg->cmd == ZYGOTE64_INJECTED ? &status64 : &status32;
        status->zygote_injected = true;

        update_status(NULL);
        arm_quiescence_timer();

        break;
      }
      case DAEMON64_SET_INFO:
      case DAEMON32_SET_INFO: {
        const char *daemon_name = (msg->cmd == DAEMON64_SET_INFO ? "ReZygiskd64" : "ReZygiskd32");

        LOGD("Received %s info", daemon_name);

        /* INFO: Don't try to parse the data if too small */
        if (msg->len != (size_t)nread - sizeof(struct rzd_msg_header) || msg->len < sizeof(struct rzd_info_payload)) {
          LOGE("truncated %s info", daemon_name);

          break;
        }

        struct environment_information *environment_information = msg->cmd == DAEMON64_SET_INFO ? &environment_information64 : &environment_information32;
        if (environment_information->root_impl) {
          LOGD("freeing old %s root impl", daemon_name);

          free((void *)environment_information->root_impl);
          environment_information->root_impl = NULL;
        }

        struct rzd_info_payload *info = (void *)msg->data;
        environment_information->root_impl = strndup(info->impl, sizeof(info->impl));
        if (environment_information->root_impl == NULL) {
          PLOGE("malloc %s root impl", daemon_name);

          break;
        }

        LOGD("%s root impl: %s", daemon_name, environment_information->root_impl);

        if (environment_information->modules) {
          LOGD("freeing old %s modules", daemon_name);

          for (size_t i = 0; i < environment_information->modules_len; i++) {
            free((void *)environment_information->modules[i]);
          }

          free((void *)environment_information->modules);
          environment_information->modules = NULL;
        }

        environment_information->modules_len = info->modules_count;
        environment_information->modules = info->modules_count > 0 ? malloc(info->modules_count * sizeof(char *)) : NULL;
        if (info->modules_count > 0 && environment_information->modules == NULL) {
          PLOGE("malloc %s modules", daemon_name);

          free((void *)environment_information->root_impl);
          environment_information->root_impl = NULL;

          break;
        }

        char *raw_modules = info->data;
        char *end = (char *)msg + nread;

        /* INFO: Retrieve the list of n NULL-terminated strings, one after the other */
        size_t i;
        for (i = 0; i < environment_information->modules_len; i++) {
          if (raw_modules >= end) {
            LOGE("Found truncated %s modules, expected %u, got %zu", daemon_name, environment_information->modules_len, i);

            goto set_info_modules_cleanup;
          }

          environment_information->modules[i] = strndup(raw_modules, (size_t)(end - raw_modules));
          if (environment_information->modules[i] == NULL) {
            PLOGE("malloc %s module name", daemon_name);

            goto set_info_modules_cleanup;
          }

          LOGD("%s module %zu: %s", daemon_name, i, environment_information->modules[i]);

          raw_modules += strlen(environment_information->modules[i]) + 1;
        }

        update_status(NULL);

        break;

        set_info_modules_cleanup:
          free((void *)environment_information->root_impl);
          environment_information->root_impl = NULL;

          for (size_t j = 0; j < i; j++) {
            free((void *)environment_information->modules[j]);
          }

          free((void *)environment_information->modules);
          environment_information->modules = NULL;

          break;
      }
      case DAEMON64_SET_ERROR_INFO:
      case DAEMON32_SET_ERROR_INFO: {
        const char *daemon_name = (msg->cmd == DAEMON64_SET_ERROR_INFO ? "ReZygiskd64" : "ReZygiskd32");

        LOGD("Received %s error info", daemon_name);

        if (msg->len != (size_t)nread - sizeof(struct rzd_msg_header) || msg->len == 0) {
          LOGE("truncated %s error info", daemon_name);

          break;
        }

        struct rezygiskd_status *status = msg->cmd == DAEMON64_SET_ERROR_INFO ? &status64 : &status32;
        if (status->daemon_error_info) {
          LOGD("freeing old %s error info", daemon_name);

          free(status->daemon_error_info);
          status->daemon_error_info = NULL;
        }

        status->daemon_error_info = strndup(msg->data, msg->len);
        if (status->daemon_error_info == NULL) {
          PLOGE("malloc %s error info", daemon_name);

          break;
        }
        LOGD("%s error info: %s", daemon_name, status->daemon_error_info);

        update_status(NULL);

        break;
      }
    }

    free(msg);
  }
}

void rezygiskd_listener_stop() {
  if (monitor_sock_fd >= 0) close(monitor_sock_fd);
  monitor_sock_fd = -1;
}

#define MAX_RETRY_COUNT 5
#define MAX_DAEMON_RESTARTS 3

static unsigned int daemon_restart_attempts64 = 0;
static unsigned int daemon_restart_attempts32 = 0;

#define CREATE_ZYGOTE_START_COUNTER(abi)             \
  struct timespec last_zygote##abi = {               \
    .tv_sec = 0,                                     \
    .tv_nsec = 0                                     \
  };                                                 \
                                                     \
  int count_zygote ## abi = 0;                       \
  bool should_stop_inject ## abi() {                 \
    struct timespec now = {};                        \
    clock_gettime(CLOCK_MONOTONIC, &now);            \
    if (now.tv_sec - last_zygote ## abi.tv_sec < 30) \
      count_zygote ## abi++;                         \
    else                                             \
      count_zygote ## abi = 0;                       \
                                                     \
    last_zygote##abi = now;                          \
                                                     \
    return count_zygote##abi >= MAX_RETRY_COUNT;     \
  }

CREATE_ZYGOTE_START_COUNTER(64)
CREATE_ZYGOTE_START_COUNTER(32)

static bool ensure_daemon_created(bool is_64bit) {
  struct rezygiskd_status *status = is_64bit ? &status64 : &status32;
  unsigned int *restart_attempts = is_64bit ?
      &daemon_restart_attempts64 : &daemon_restart_attempts32;
  if (status->daemon_pid != -1) {
    LOGI("ReZygiskd%s already running", is_64bit ? "64" : "32");
    return status->daemon_running;
  }

  if (*restart_attempts > MAX_DAEMON_RESTARTS) {
    LOGE("ReZygiskd%s restart budget exhausted (%u/%u)",
         is_64bit ? "64" : "32", *restart_attempts, MAX_DAEMON_RESTARTS);
    return false;
  }

  pid_t pid = fork();
  if (pid < 0) {
    PLOGE("create ReZygiskd%s", is_64bit ? "64" : "32");

    return false;
  }

  if (pid == 0) {
    char daemon_name[PATH_MAX];
    int dn_n = snprintf(daemon_name, sizeof(daemon_name), "./bin/zygiskd%s", is_64bit ? "64" : "32");
    if (dn_n <= 0 || (size_t)dn_n >= sizeof(daemon_name)) {
      LOGE("daemon path truncated");
      exit(1);
    }

    execl(daemon_name, daemon_name, NULL);

    PLOGE("exec ReZygiskd%s failed", is_64bit ? "64" : "32");

    exit(1);
  }

  status->supported = true;
  status->daemon_pid = pid;
  status->daemon_running = true;
  free(status->daemon_error_info);
  status->daemon_error_info = NULL;
  if (*restart_attempts != 0)
    LOGI("ReZygiskd%s restarted (attempt %u/%u)",
         is_64bit ? "64" : "32", *restart_attempts,
         MAX_DAEMON_RESTARTS);

  update_status(NULL);
  return true;
}

#define CHECK_DAEMON_EXIT(abi)                                    \
  if (status##abi.supported && pid == status##abi.daemon_pid) {   \
    char status_str[64];                                          \
    parse_status(sigchld_status, status_str, sizeof(status_str)); \
                                                                  \
    LOGW("daemon" #abi " pid %d exited: %s", pid, status_str);    \
    status##abi.daemon_running = false;                           \
    status##abi.daemon_pid = -1;                                  \
    if (daemon_restart_attempts##abi < UINT_MAX)                  \
      daemon_restart_attempts##abi++;                             \
                                                                  \
    free(status##abi.daemon_error_info);                          \
    status##abi.daemon_error_info = strdup(status_str);           \
    if (!status##abi.daemon_error_info)                           \
      LOGE("malloc daemon" #abi " error info failed");            \
                                                                  \
    if (daemon_restart_attempts##abi > MAX_DAEMON_RESTARTS)       \
      LOGE("daemon" #abi " restart budget exhausted");            \
                                                                  \
    update_status(NULL);                                          \
    continue;                                                     \
  }

#define PRE_INJECT_64                                                   \
  if (zygote_program_is_primary(program)) {                            \
    tracer = "./bin/zygisk-ptrace64";                                    \
    if (should_stop_inject64()) {                                        \
      LOGW("64-bit Zygote restarted too many times, stop injecting");    \
      tracing_state = monitor_state_transition(tracing_state, MONITOR_STATE_STOP);                                          \
      monitor_stop_reason = "64-bit Zygote crashed";                     \
      update_status(NULL);                                      \
      ptrace(PTRACE_INTERRUPT, 1, 0, 0);                                 \
      break;                                                             \
    }                                                                     \
    if (!ensure_daemon_created(true)) {                                  \
      LOGW("ReZygiskd 64-bit not running, stop injecting");              \
      tracing_state = monitor_state_transition(tracing_state, MONITOR_STATE_STOP);                                          \
      monitor_stop_reason = "ReZygiskd not running";                     \
      update_status(NULL);                                      \
      ptrace(PTRACE_INTERRUPT, 1, 0, 0);                                 \
      break;                                                             \
    }                                                                     \
  }

/* Read PPid from /proc/<pid>/stat. The command name is parenthesized and
 * may itself contain spaces or ')', so parse after the final ')'. */
static pid_t monitor_parent_pid(pid_t pid) {
  char path[64];
  snprintf(path, sizeof(path), "/proc/%d/stat", pid);

  FILE *fp = fopen(path, "r");
  if (fp == NULL) return 0;

  char line[4096];
  if (fgets(line, sizeof(line), fp) == NULL) {
    fclose(fp);
    return 0;
  }
  fclose(fp);

  char *right_paren = strrchr(line, ')');
  if (right_paren == NULL) return 0;

  char state = 0;
  int parent = 0;
  if (sscanf(right_paren + 1, " %c %d", &state, &parent) != 2) return 0;
  return (pid_t)parent;
}

/*
 * A monitor started after KernelSU LKM late-load cannot observe the original
 * zygote fork: init and app_process64 already exist before PTRACE_O_TRACEFORK
 * is installed. Once init is seized, respawn only the oldest ARM64 app_process
 * that is a direct init child. Normal boot finds none, while late-load gets a
 * fresh init-managed zygote whose fork is then handled by the regular path.
 */
static void respawn_stale_zygote(void) {
  DIR *proc = opendir("/proc");
  if (proc == NULL) {
    PLOGE("opendir /proc for late-load scan");
    return;
  }

  pid_t stale_zygote = 0;
  struct dirent *entry;
  while ((entry = readdir(proc)) != NULL) {
    if (entry->d_name[0] < '0' || entry->d_name[0] > '9') continue;

    char *end = NULL;
    long value = strtol(entry->d_name, &end, 10);
    if (end == entry->d_name || *end != '\0' || value <= 1 || value > INT_MAX) continue;

    pid_t pid = (pid_t)value;
    if (monitor_parent_pid(pid) != 1) continue;

    char program[PATH_MAX];
    if (get_program(pid, program, sizeof(program)) == -1) continue;
    if (!zygote_program_is_primary(program)) continue;
    if (!is_arm64_process(pid)) continue;

    if (stale_zygote == 0 || pid < stale_zygote) stale_zygote = pid;
  }

  closedir(proc);
  if (stale_zygote == 0) return;

  /* Revalidate immediately before signaling to reduce PID-reuse risk. */
  char program[PATH_MAX];
  if (monitor_parent_pid(stale_zygote) != 1 ||
      get_program(stale_zygote, program, sizeof(program)) == -1 ||
      !zygote_program_is_primary(program) ||
      !is_arm64_process(stale_zygote)) {
    LOGW("late-load zygote candidate %d changed during scan; not restarting", stale_zygote);
    return;
  }

  LOGW("late-load: restarting existing ARM64 zygote pid %d so init can create an injectable instance", stale_zygote);
  if (kill(stale_zygote, SIGKILL) == -1) PLOGE("kill stale zygote %d", stale_zygote);
}


int sigchld_signal_fd;
struct signalfd_siginfo sigchld_fdsi;
int sigchld_status;

static struct tracee_tracker sigchld_processes;

static bool claim_init_tracer() {
  if (ptrace(PTRACE_SEIZE, 1, 0, PTRACE_O_TRACEFORK) == -1) {
    /* INFO: In cases where, for example, 2 ReZygisks were executed, the second
               process won't be able to seize init due to limitations of ptrace.
               In this case, we should just exit the second process to avoid
               conflicts. */
    if (errno == EPERM) {
      LOGW("Another process is already tracing init");

      update_status("❌ Multiple Zygisks functioning");
    } else {
      PLOGE("failed to seize init");
    }

    return false;
  }

  return true;
}

static void release_traced_process(pid_t pid, int wait_status) {
  if (!WIFSTOPPED(wait_status)) {
    (void)tracee_tracker_remove(&sigchld_processes, pid);
    return;
  }

  /* Deliver genuine signal-delivery stops; suppress our synthetic SIGSTOP. */
  int signal_to_deliver = 0;
  if ((wait_status >> 16) == 0 && WSTOPSIG(wait_status) != SIGSTOP)
    signal_to_deliver = WSTOPSIG(wait_status);

  if (ptrace(PTRACE_DETACH, pid, 0, signal_to_deliver) == 0 ||
      errno == ESRCH) {
    (void)tracee_tracker_remove(&sigchld_processes, pid);
    return;
  }

  PLOGE("PTRACE_DETACH for tracee %d", pid);

  /*
   * A failed detach must not silently orphan a ptrace-stopped task. Resume it
   * and keep it tracked so later SIGCHLD/exec/exit events still have an owner.
   */
  if (ptrace(PTRACE_CONT, pid, 0, signal_to_deliver) == 0) {
    LOGW("Detach failed for tracee %d; continued it and retained tracking", pid);
    return;
  }
  if (errno == ESRCH) {
    (void)tracee_tracker_remove(&sigchld_processes, pid);
    return;
  }

  PLOGE("PTRACE_CONT recovery for tracee %d; retaining tracker entry", pid);
}

bool sigchld_listener_init() {
  tracee_tracker_destroy(&sigchld_processes);
  tracee_tracker_init(&sigchld_processes);

  sigset_t mask;
  sigemptyset(&mask);
  sigaddset(&mask, SIGCHLD);

  if (sigprocmask(SIG_BLOCK, &mask, NULL) == -1) {
    PLOGE("set sigprocmask");

    return false;
  }

  sigchld_signal_fd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
  if (sigchld_signal_fd == -1) {
    PLOGE("create signalfd");

    return false;
  }

  return true;
}

void sigchld_listener_callback() {
  while (1) {
    ssize_t s = read(sigchld_signal_fd, &sigchld_fdsi, sizeof(sigchld_fdsi));
    if (s == -1) {
      if (errno == EAGAIN) break;

      PLOGE("read signalfd");

      continue;
    }

    if (s != sizeof(sigchld_fdsi)) {
      LOGE("read %zu != %zu", s, sizeof(sigchld_fdsi));

      continue;
    }

    if (sigchld_fdsi.ssi_signo != SIGCHLD) {
      LOGE("No sigchld received");

      continue;
    }

    int pid;
    while ((pid = waitpid_retry(-1, &sigchld_status, __WALL | WNOHANG)) != 0) {
      if (pid == -1) {
        if ((tracing_state == STOPPED || tracing_state == IDLE) && errno == ECHILD) break;
        PLOGE("waitpid");
        break;
      }

      if (pid == 1) {
        if (STOPPED_WITH(SIGTRAP, PTRACE_EVENT_FORK)) {
          long child_pid;

          ptrace(PTRACE_GETEVENTMSG, pid, 0, &child_pid);

          LOGV("Forked %ld", child_pid);
        } else if (STOPPED_WITH(SIGTRAP, PTRACE_EVENT_STOP) && detach_to_idle) {
          detach_to_idle = false;
          if (enter_idle_state()) continue;

          LOGW("Idle transition aborted; staying attached to init");
          if (ptrace(PTRACE_CONT, 1, 0, 0) == -1 && errno != ESRCH)
            PLOGE("PTRACE_CONT init after aborted idle transition");
          arm_quiescence_timer();
          continue;
        } else if (STOPPED_WITH(SIGTRAP, PTRACE_EVENT_STOP) && tracing_state == STOPPING) {
          if (ptrace(PTRACE_DETACH, 1, 0, 0) == -1) PLOGE("failed to detach init");

          tracing_state = monitor_state_transition(tracing_state, MONITOR_STATE_STOPPED_EVENT);

          LOGI("Stopped tracing init");
          /* Publish the completed STOPPING -> STOPPED transition, not only intent. */
          update_status(NULL);

          continue;
        }

        if (WIFSTOPPED(sigchld_status)) {
          if (WPTEVENT(sigchld_status) == 0) {
            if (WSTOPSIG(sigchld_status) != SIGSTOP && WSTOPSIG(sigchld_status) != SIGTSTP && WSTOPSIG(sigchld_status) != SIGTTIN && WSTOPSIG(sigchld_status) != SIGTTOU) {
              LOGW("Injecting signal sent to init: %s %d", sigabbrev_np(WSTOPSIG(sigchld_status)), WSTOPSIG(sigchld_status));

              ptrace(PTRACE_CONT, pid, 0, WSTOPSIG(sigchld_status));

              continue;
            } else {
              LOGW("Suppressing stop signal sent to init: %s %d", sigabbrev_np(WSTOPSIG(sigchld_status)), WSTOPSIG(sigchld_status));
            }
          }

          ptrace(PTRACE_CONT, pid, 0, 0);
        }

        continue;
      }

      CHECK_DAEMON_EXIT(64)
      CHECK_DAEMON_EXIT(32)

      if (!tracee_tracker_contains(&sigchld_processes, (pid_t)pid)) {
        LOGV("New process %d attached", pid);

        if (!tracee_tracker_add(&sigchld_processes, (pid_t)pid)) {
          PLOGE("track newly attached process %d", pid);
          release_traced_process((pid_t)pid, sigchld_status);
          continue;
        }

        if (ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_TRACEEXEC) == -1) {
          PLOGE("PTRACE_SETOPTIONS for new process %d", pid);
          release_traced_process((pid_t)pid, sigchld_status);
          continue;
        }

        if (ptrace(PTRACE_CONT, pid, 0, 0) == -1) {
          PLOGE("PTRACE_CONT for new process %d", pid);
          release_traced_process((pid_t)pid, sigchld_status);
          continue;
        }

        continue;
      } else {
        if (STOPPED_WITH(SIGTRAP, PTRACE_EVENT_EXEC)) {
          char program[PATH_MAX];
          if (get_program(pid, program, sizeof(program)) == -1) {
            LOGW("failed to get program %d; releasing ptrace stop", pid);
            release_traced_process((pid_t)pid, sigchld_status);

            continue;
          }

          LOGV("%d program %s", pid, program);

          const char *tracer = NULL;

          do {
            if (tracing_state != TRACING) {
              LOGD("Stopped injecting %d because status is not set to tracing", pid);

              break;
            }

            PRE_INJECT_64

            if (tracer != NULL) {
              if (zygote_program_is_primary(program))
                record_zygote_process(&status64, (pid_t)pid);
              LOGD("Stopping %d (program: %s, tracer: %s)", pid, program, tracer);

              if (kill(pid, SIGSTOP) == -1) {
                PLOGE("SIGSTOP target process %d before tracer handoff", pid);
                break;
              }
              if (ptrace(PTRACE_CONT, pid, 0, 0) == -1) {
                PLOGE("PTRACE_CONT target process %d before tracer handoff", pid);
                break;
              }

              int stop_status = 0;
              pid_t waited_pid = waitpid_retry(pid, &stop_status, __WALL);
              if (waited_pid != pid) {
                if (waited_pid == -1)
                  PLOGE("waitpid target process %d before tracer handoff", pid);
                else
                  LOGE("waitpid returned %d for target process %d", waited_pid, pid);
                break;
              }
              sigchld_status = stop_status;

              if (!STOPPED_WITH(SIGSTOP, 0)) {
                char stop_status_text[64];
                parse_status(sigchld_status, stop_status_text, sizeof(stop_status_text));
                LOGE("Target process %d did not stop with our SIGSTOP: %s",
                     pid, stop_status_text);
                break;
              }

              LOGD("Detaching %d", pid);
              if (ptrace(PTRACE_DETACH, pid, 0, SIGSTOP) == -1) {
                PLOGE("PTRACE_DETACH before spawning zygote tracer %d", pid);
                break;
              }

              {
                sigchld_status = 0;
                int p = fork_dont_care();

                if (p == 0) {
                  char pid_str[32];
                  snprintf(pid_str, sizeof(pid_str), "%d", pid);

                  LOGI("exec tracer command: %s trace %s", tracer, pid_str);

                  /* INFO: Only restart companions if it's not the first time */
                  if (zygote_program_is_primary(program) && count_zygote64 > 1) {
                    execl(tracer, basename(tracer), "trace", pid_str, "--restart", NULL);
                  } else {
                    execl(tracer, basename(tracer), "trace", pid_str, NULL);
                  }

                  PLOGE("exec zygote tracer failed; resuming process %d", pid);
                  if (kill(pid, SIGCONT) == -1 && errno != ESRCH)
                    PLOGE("SIGCONT after tracer exec failure for %d", pid);
                  _exit(1);
                } else if (p == -1) {
                  PLOGE("fork zygote tracer");
                  if (kill(pid, SIGCONT) == -1 && errno != ESRCH)
                    PLOGE("SIGCONT after tracer fork failure for %d", pid);
                }
              }
            }
          } while (false);
        } else {
          char status_str[64];
          parse_status(sigchld_status, status_str, sizeof(status_str));

          LOGW("process %d received unknown sigchld_status %s", pid, status_str);
        }

        if (WIFSTOPPED(sigchld_status))
          LOGV("detach process %d", pid);
        release_traced_process((pid_t)pid, sigchld_status);
      }
    }
  }
}

void sigchld_listener_stop() {
  if (sigchld_signal_fd >= 0) close(sigchld_signal_fd);
  sigchld_signal_fd = -1;

  tracee_tracker_destroy(&sigchld_processes);
}

static char pre_section[1024];
static char post_section[1024];

/*
 * Preserve module.prop syntax when copying property lines. append_text()
 * intentionally replaces control characters with spaces for UI text, but
 * doing that here collapses every property into one line and makes root
 * managers parse the remaining keys as part of description.
 */
static void append_prop_text(char *dst, size_t cap, const char *src) {
  size_t used = strlen(dst);
  if (used >= cap - 1) return;

  size_t remaining = cap - used - 1;
  size_t len = strnlen(src, remaining);
  memcpy(dst + used, src, len);
  dst[used + len] = '\0';
}

static void append_text(char *dst, size_t cap, const char *src) {
  size_t used = strlen(dst);
  if (used >= cap - 1) return;

  while (*src != '\0' && used < cap - 1) {
    unsigned char c = (unsigned char)*src++;
    dst[used++] = (c < 0x20 || c == 0x7f) ? ' ' : (char)c;
  }
  dst[used] = '\0';
}

static bool module_has_zn_manifest(const char *id) {
  if (id == NULL || id[0] == '\0' || strchr(id, '/') != NULL ||
      strcmp(id, ".") == 0 || strcmp(id, "..") == 0) {
    return false;
  }
  char path[PATH_MAX];
  int n = snprintf(path, sizeof(path), "/data/adb/modules/%s/zn_modules.txt", id);
  if (n <= 0 || (size_t)n >= sizeof(path)) return false;
  struct stat st;
  return lstat(path, &st) == 0 && S_ISREG(st.st_mode);
}

/* Module IDs are grouped into regular Zygisk modules and ZN modules on the module card. */
static void build_module_text(char *dst, size_t cap) {
  dst[0] = '\0';
  if (environment_information64.modules == NULL || environment_information64.modules_len == 0) return;

  char zygisk_list[512] = "";
  char zn_list[512] = "";
  bool first_zygisk = true;
  bool first_zn = true;

  for (uint32_t i = 0; i < environment_information64.modules_len; i++) {
    const char *name = environment_information64.modules[i];
    if (name == NULL || name[0] == '\0') continue;

    if (module_has_zn_manifest(name)) {
      if (!first_zn) append_text(zn_list, sizeof(zn_list), ", ");
      append_text(zn_list, sizeof(zn_list), name);
      first_zn = false;
    } else {
      if (!first_zygisk) append_text(zygisk_list, sizeof(zygisk_list), ", ");
      append_text(zygisk_list, sizeof(zygisk_list), name);
      first_zygisk = false;
    }
  }

  if (!first_zygisk) {
    append_text(dst, cap, "Zygisk: ");
    append_text(dst, cap, zygisk_list);
    append_text(dst, cap, " · ");
  }
  if (!first_zn) {
    append_text(dst, cap, "ZN: ");
    append_text(dst, cap, zn_list);
    append_text(dst, cap, " · ");
  }
}

#define WRITE_STATUS_ABI(suffix)                                                     \
  if (status ## suffix.supported) {                                                  \
    append_text(status_text, sizeof(status_text), ", ReZygisk " # suffix "-bit: ");                            \
                                                                                     \
    if (tracing_state != TRACING && tracing_state != IDLE) append_text(status_text, sizeof(status_text), "❌");                         \
    else if (status ## suffix.zygote_injected && status ## suffix.daemon_running)    \
      append_text(status_text, sizeof(status_text), "✅");                                                     \
    else append_text(status_text, sizeof(status_text), "⚠️");                                                  \
                                                                                     \
    if (!status ## suffix.daemon_running) {                                          \
      if (status ## suffix.daemon_error_info) {                                      \
        append_text(status_text, sizeof(status_text), "(ReZygiskd: ");                                         \
        append_text(status_text, sizeof(status_text), status ## suffix.daemon_error_info);                     \
        append_text(status_text, sizeof(status_text), ")");                                                    \
      } else {                                                                       \
        append_text(status_text, sizeof(status_text), "(ReZygiskd: not running)");                             \
      }                                                                              \
    }                                                                                \
  }

static void write_json_string(FILE *out, const char *value) {
  fputc('"', out);
  if (value != NULL) {
    const unsigned char *p = (const unsigned char *)value;
    for (; *p != '\0'; ++p) {
      switch (*p) {
        case '"': fputs("\\\"", out); break;
        case '\\': fputs("\\\\", out); break;
        case '\b': fputs("\\b", out); break;
        case '\f': fputs("\\f", out); break;
        case '\n': fputs("\\n", out); break;
        case '\r': fputs("\\r", out); break;
        case '\t': fputs("\\t", out); break;
        default:
          if (*p < 0x20) fprintf(out, "\\u%04x", (unsigned int)*p);
          else fputc(*p, out);
      }
    }
  }
  fputc('"', out);
}

static const char *monitor_state_name(enum ptracer_tracing_state state) {
  switch (state) {
    case TRACING: return "tracing";
    case STOPPING: return "stopping";
    case STOPPED: return "stopped";
    case EXITING: return "exiting";
    case IDLE: return "idle";
  }
  return "unknown";
}

static void write_json_modules(FILE *out,
                               const struct environment_information *info) {
  fputc('[', out);
  for (uint32_t i = 0; i < info->modules_len; ++i) {
    if (i != 0) fputs(", ", out);
    write_json_string(out, info->modules ? info->modules[i] : NULL);
  }
  fputc(']', out);
}

static bool update_status(const char *message) {
  char module_text[1024];
  build_module_text(module_text, sizeof(module_text));

  char prop_tmp[PATH_MAX];
  FILE *prop = open_status_file("/data/adb/modules/rezygisk/module.prop", prop_tmp, sizeof(prop_tmp));
  if (prop == NULL) {
    PLOGE("failed to open prop");

    return false;
  }

  if (message) {
    fprintf(prop, "%s[%s] %s%s", pre_section, message, module_text, post_section);
    return commit_status_file(prop, prop_tmp, "/data/adb/modules/rezygisk/module.prop");
  }

  char status_text[256] = "Monitor: ";
  switch (tracing_state) {
    case TRACING: [[fallthrough]];
    case IDLE: {
      append_text(status_text, sizeof(status_text), "✅");

      break;
    }
    case STOPPING: [[fallthrough]];
    case STOPPED: {
      append_text(status_text, sizeof(status_text), "⛔");

      break;
    }
    case EXITING: {
      append_text(status_text, sizeof(status_text), "❌");

      break;
    }
  }

  WRITE_STATUS_ABI(64)
  WRITE_STATUS_ABI(32)

  fprintf(prop, "%s[%s] %s%s", pre_section, status_text, module_text, post_section);
  if (!commit_status_file(prop, prop_tmp, "/data/adb/modules/rezygisk/module.prop")) return false;

  {
    char json_tmp[PATH_MAX];
    FILE *json = open_status_file("/data/adb/rezygisk/state.json", json_tmp, sizeof(json_tmp));
    if (json == NULL) {
      PLOGE("failed to open state.json");
      return false;
    }

    struct timespec now = { 0 };
    (void)clock_gettime(CLOCK_MONOTONIC, &now);
    uint64_t uptime_ms = (uint64_t)now.tv_sec * 1000U +
                         (uint64_t)now.tv_nsec / 1000000U;

    fputs("{\n  \"schema_version\": 1,\n  \"uptime_ms\": ", json);
    fprintf(json, "%" PRIu64, uptime_ms);
    fputs(",\n  \"root\": ", json);
    const char *root_name = environment_information64.root_impl ?
        environment_information64.root_impl : environment_information32.root_impl;
    if (root_name != NULL) write_json_string(json, root_name);
    else fputs("null", json);

    fputs(",\n  \"monitor\": {\n    \"pid\": ", json);
    fprintf(json, "%d,\n    \"state\": ", getpid());
    write_json_string(json, monitor_state_name(tracing_state));
    fputs(",\n    \"state_code\": ", json);
    fprintf(json, "%d,\n    \"reason\": ", tracing_state);
    write_json_string(json, monitor_stop_reason);
    fputs("\n  },\n  \"daemon\": {", json);

    bool comma = false;
    if (status64.supported) {
      fputs("\n    \"64\": {\n      \"pid\": ", json);
      fprintf(json, "%d,\n      \"running\": %s,\n      \"error\": ",
              status64.daemon_pid,
              status64.daemon_running ? "true" : "false");
      write_json_string(json, status64.daemon_error_info);
      fputs(",\n      \"modules\": ", json);
      write_json_modules(json, &environment_information64);
      fputs("\n    }", json);
      comma = true;
    }
    if (status32.supported) {
      if (comma) fputs(",", json);
      fputs("\n    \"32\": {\n      \"pid\": ", json);
      fprintf(json, "%d,\n      \"running\": %s,\n      \"error\": ",
              status32.daemon_pid,
              status32.daemon_running ? "true" : "false");
      write_json_string(json, status32.daemon_error_info);
      fputs(",\n      \"modules\": ", json);
      write_json_modules(json, &environment_information32);
      fputs("\n    }", json);
    }
    if (status64.supported || status32.supported) fputc('\n', json);
    fputs("  },\n  \"zygote\": {", json);
    if (status64.supported) {
      fprintf(json, "\n    \"64\": %s", status64.zygote_injected ? "true" : "false");
      if (status32.supported) fputc(',', json);
      fputc('\n', json);
    }
    if (status32.supported) {
      fprintf(json, "    \"32\": %s\n", status32.zygote_injected ? "true" : "false");
    }
    fputs("  }\n}\n", json);

    if (!commit_status_file(json, json_tmp, "/data/adb/rezygisk/state.json"))
      return false;
  }

  LOGI("status updated: %s", status_text);

  return true;
}

static bool prepare_environment() {
  /* Always parse the immutable installer snapshot, never the live file.
   * The live description already contains monitor status and would otherwise
   * be decorated again every time the monitor process restarts. */
  FILE *orig_prop = fopen("/data/adb/modules/rezygisk/module.prop.bak", "r");
  if (orig_prop == NULL) {
    PLOGE("failed to open orig prop");

    return false;
  }

  bool after_description = false;

  char line[1024];
  while (fgets(line, sizeof(line), orig_prop) != NULL) {
    if (strncmp(line, "description=", strlen("description=")) == 0) {
      append_prop_text(pre_section, sizeof(pre_section), "description=");
      append_prop_text(post_section, sizeof(post_section), line + strlen("description="));
      after_description = true;

      continue;
    }

    if (after_description) append_prop_text(post_section, sizeof(post_section), line);
    else append_prop_text(pre_section, sizeof(pre_section), line);
  }

  fclose(orig_prop);

  return true;
}

void init_monitor() {
  LOGI("ReZygisk %s", ZKSU_VERSION);

  if (!prepare_environment()) exit(1);

  if (!claim_init_tracer()) exit(1);

  /* Publish monitor health immediately; daemon metadata arrives asynchronously. */
  (void)update_status(NULL);

  /* On normal boot this is a no-op. In KernelSU late-load it refreshes the
   * pre-existing zygote after init tracing is active. */
  respawn_stale_zygote();

  if (!monitor_events_init()) exit(1);

  if (!rezygiskd_listener_init()) {
    LOGE("failed to create socket");
    monitor_events_destroy();
    exit(1);
  }

  if (!monitor_events_register_event(rezygiskd_listener_callback,
                                     monitor_sock_fd, EPOLLIN | EPOLLET)) {
    rezygiskd_listener_stop();
    monitor_events_destroy();
    exit(1);
  }

  if (sigchld_listener_init() == false) {
    LOGE("failed to create signalfd");
    rezygiskd_listener_stop();
    monitor_events_destroy();
    exit(1);
  }

  if (!monitor_events_register_event(sigchld_listener_callback,
                                     sigchld_signal_fd, EPOLLIN | EPOLLET)) {
    rezygiskd_listener_stop();
    sigchld_listener_stop();
    monitor_events_destroy();
    exit(1);
  }

  (void)setup_idle_detach();
  monitor_events_loop();

  detach_to_idle = false;
  close_zygote_pidfds();
  close_quiescence_timer();

  /* INFO: Once it stops the loop, we cannot access the epool data, so we
             either manually call the stops or save to a structure. */
  rezygiskd_listener_stop();
  sigchld_listener_stop();

  if (status64.daemon_info) free(status64.daemon_info);
  if (status64.daemon_error_info) free(status64.daemon_error_info);
  if (status32.daemon_info) free(status32.daemon_info);
  if (status32.daemon_error_info) free(status32.daemon_error_info);

  if (environment_information64.root_impl) free((void *)environment_information64.root_impl);
  if (environment_information64.modules) {
    for (uint32_t i = 0; i < environment_information64.modules_len; i++) {
      free((void *)environment_information64.modules[i]);
    }
    free((void *)environment_information64.modules);
  }

  if (environment_information32.root_impl) free((void *)environment_information32.root_impl);
  if (environment_information32.modules) {
    for (uint32_t i = 0; i < environment_information32.modules_len; i++) {
      free((void *)environment_information32.modules[i]);
    }
    free((void *)environment_information32.modules);
  }

  LOGI("Terminating ReZygisk monitor");
}

int send_control_command(enum rezygiskd_command cmd) {
  int sockfd = socket(PF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (sockfd == -1) return -1;

  struct sockaddr_un addr = {
    .sun_family = AF_UNIX,
    .sun_path = { 0 }
  };

  size_t sun_path_len = snprintf(addr.sun_path, sizeof(addr.sun_path), "%s/%s", rezygiskd_get_path(), SOCKET_NAME);

  socklen_t socklen = sizeof(sa_family_t) + sun_path_len;

  struct rzd_msg_header msg = {
    .cmd = cmd,
    .len = 0
  };
  ssize_t nsend = sendto(sockfd, (void *)&msg, sizeof(msg), 0, (struct sockaddr *)&addr, socklen);

  close(sockfd);

  return nsend != (ssize_t)sizeof(struct rzd_msg_header) ? -1 : 0;
}
