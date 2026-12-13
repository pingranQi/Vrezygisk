#include <stdlib.h>
#include <dirent.h>
#include <limits.h>
#include <stdint.h>
#include <signal.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <fcntl.h>

#include <unistd.h>
#include <sys/epoll.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>

#include "daemon.h"
#include "socket_utils.h"
#include "utils.h"

#include "monitor.h"
#include "monitor_event_loop.h"
#include "monitor_state.h"
#include "zygote_targets.h"
#include "proc_stat.h"
#include "pidfd_utils.h"

#define SOCKET_NAME "init_monitor"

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

static bool request_stop_tracing(const char *reason) {
  if (tracing_state != TRACING) return false;

  if (ptrace(PTRACE_INTERRUPT, 1, 0, 0) == -1) {
    PLOGE("PTRACE_INTERRUPT init");
    return false;
  }

  tracing_state = monitor_state_transition(tracing_state, MONITOR_STATE_STOP);
  monitor_stop_reason = reason;
  return true;
}

struct rezygiskd_status {
  bool supported;
  bool zygote_injected;
  bool daemon_running;
  pid_t daemon_pid;
  char *daemon_info;
  char *daemon_error_info;
};

struct rezygiskd_status status64 = {
  .supported = false,
  .zygote_injected = false,
  .daemon_running = false,
  .daemon_pid = -1,
  .daemon_info = NULL,
  .daemon_error_info = NULL
};
struct rezygiskd_status status32 = {
  .supported = false,
  .zygote_injected = false,
  .daemon_running = false,
  .daemon_pid = -1,
  .daemon_info = NULL,
  .daemon_error_info = NULL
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

  size_t sun_path_len = sprintf(addr.sun_path, "%s/%s", rezygiskd_get_path(), SOCKET_NAME);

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
#define MAX_RZD_DATAGRAM_SIZE (1024U * 1024U)

struct rzd_info_payload {
  char impl[LONGEST_ROOT_IMPL_NAME];
  uint32_t modules_count;
  char data[0];
} __attribute__((packed));

void rezygiskd_listener_callback() {
  while (1) {
    ssize_t dlen = recv(monitor_sock_fd, NULL, 0, MSG_PEEK | MSG_TRUNC);
    if (dlen == -1) {
      if (errno == EINTR) continue;
      if (errno == EWOULDBLOCK) break;

      PLOGE("recv socket size");

      break;
    }

    if ((size_t)dlen > MAX_RZD_DATAGRAM_SIZE) {
      LOGE("Discarding oversized monitor datagram: %zd bytes", dlen);

      /* A one-byte read consumes the complete SOCK_DGRAM packet. */
      char tmp;
      recv(monitor_sock_fd, &tmp, sizeof(tmp), 0);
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
      int saved_errno = errno;
      free(msg);

      if (saved_errno == EINTR) continue;
      if (saved_errno == EWOULDBLOCK) break;

      errno = saved_errno;
      PLOGE("recv socket");
      break;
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

          tracing_state = monitor_state_transition(tracing_state, MONITOR_STATE_START);
          monitor_stop_reason = NULL;
        } else if (tracing_state == STOPPED) {
          LOGI("Start tracing init");

          if (ptrace(PTRACE_SEIZE, 1, 0, PTRACE_O_TRACEFORK) == -1) {
            PLOGE("PTRACE_SEIZE init on START");
            break;
          }

          tracing_state = monitor_state_transition(tracing_state, MONITOR_STATE_START);
          monitor_stop_reason = NULL;
        }

        update_status(NULL);

        break;
      }
      case STOP: {
        if (tracing_state == TRACING) {
          LOGI("Stop tracing requested");

          if (request_stop_tracing("user requested"))
            update_status(NULL);
        }

        break;
      }
      case EXIT: {
        LOGI("Prepare for exit ...");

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

        break;
      }
      case DAEMON64_SET_INFO:
      case DAEMON32_SET_INFO: {
        const char *daemon_name = (msg->cmd == DAEMON64_SET_INFO ? "ReZygiskd64" : "ReZygiskd32");

        LOGD("Received %s info", daemon_name);

        /* Validate the complete payload before touching the currently published state. */
        if (msg->len != (size_t)nread - sizeof(struct rzd_msg_header) ||
            msg->len < sizeof(struct rzd_info_payload)) {
          LOGE("truncated %s info", daemon_name);
          break;
        }

        struct rzd_info_payload *info = (void *)msg->data;
        if (memchr(info->impl, '\0', sizeof(info->impl)) == NULL) {
          LOGE("Invalid unterminated %s root implementation name", daemon_name);
          break;
        }

        size_t modules_data_len = (size_t)msg->len - sizeof(struct rzd_info_payload);
        if ((size_t)info->modules_count > modules_data_len ||
            (size_t)info->modules_count > SIZE_MAX / sizeof(char *)) {
          LOGE("Invalid %s module count: %u for %zu payload bytes",
               daemon_name, info->modules_count, modules_data_len);
          break;
        }

        struct environment_information new_info = { 0 };
        new_info.root_impl = strndup(info->impl, sizeof(info->impl));
        if (new_info.root_impl == NULL) {
          PLOGE("malloc %s root impl", daemon_name);
          break;
        }

        if (info->modules_count > 0) {
          new_info.modules = calloc((size_t)info->modules_count, sizeof(char *));
          if (new_info.modules == NULL) {
            PLOGE("malloc %s modules", daemon_name);
            free(new_info.root_impl);
            break;
          }
        }
        new_info.modules_len = info->modules_count;

        char *raw_modules = info->data;
        char *end = (char *)msg + nread;
        bool valid = true;

        /* Parse into a zero-initialized temporary array; cleanup is safe after any partial failure. */
        for (size_t i = 0; i < new_info.modules_len; i++) {
          if (raw_modules >= end) {
            LOGE("Found truncated %s modules, expected %u, got %zu",
                 daemon_name, new_info.modules_len, i);
            valid = false;
            break;
          }

          char *terminator = memchr(raw_modules, '\0', (size_t)(end - raw_modules));
          if (terminator == NULL) {
            LOGE("Unterminated %s module name at index %zu", daemon_name, i);
            valid = false;
            break;
          }

          size_t module_name_len = (size_t)(terminator - raw_modules);
          new_info.modules[i] = malloc(module_name_len + 1);
          if (new_info.modules[i] == NULL) {
            PLOGE("malloc %s module name", daemon_name);
            valid = false;
            break;
          }
          memcpy(new_info.modules[i], raw_modules, module_name_len + 1);
          LOGD("%s module %zu: %s", daemon_name, i, new_info.modules[i]);

          raw_modules = terminator + 1;
        }

        if (valid && raw_modules != end) {
          LOGE("Unexpected trailing bytes in %s module payload", daemon_name);
          valid = false;
        }

        if (!valid) {
          for (size_t i = 0; i < new_info.modules_len; i++)
            free(new_info.modules ? new_info.modules[i] : NULL);
          free(new_info.modules);
          free(new_info.root_impl);
          break;
        }

        /* Atomic publication: swap the fully constructed snapshot, then retire the old one. */
        struct environment_information *current =
            msg->cmd == DAEMON64_SET_INFO ? &environment_information64 : &environment_information32;
        struct environment_information old_info = *current;
        *current = new_info;

        LOGD("%s root impl: %s", daemon_name, current->root_impl);
        for (size_t i = 0; i < current->modules_len; i++)
          LOGD("%s module %zu: %s", daemon_name, i, current->modules[i]);

        for (size_t i = 0; i < old_info.modules_len; i++)
          free(old_info.modules ? old_info.modules[i] : NULL);
        free(old_info.modules);
        free(old_info.root_impl);

        struct rezygiskd_status *daemon_status =
            msg->cmd == DAEMON64_SET_INFO ? &status64 : &status32;
        free(daemon_status->daemon_error_info);
        daemon_status->daemon_error_info = NULL;

        update_status(NULL);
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
        char *new_error_info = strndup(msg->data, msg->len);
        if (new_error_info == NULL) {
          PLOGE("malloc %s error info", daemon_name);
          break;
        }

        /* Publish only after allocation succeeds; retain the previous diagnostic on OOM. */
        char *old_error_info = status->daemon_error_info;
        status->daemon_error_info = new_error_info;
        free(old_error_info);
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
  if (status->daemon_pid != -1) {
    LOGI("ReZygiskd%s already running", is_64bit ? "64" : "32");

    return status->daemon_running;
  }

  pid_t pid = fork();
  if (pid < 0) {
    PLOGE("create ReZygiskd%s", is_64bit ? "64" : "32");

    return false;
  }

  if (pid == 0) {
    char daemon_name[PATH_MAX] = "./bin/zygiskd";
    strcat(daemon_name, is_64bit ? "64" : "32");

    execl(daemon_name, daemon_name, NULL);

    PLOGE("exec ReZygiskd%s failed", is_64bit ? "64" : "32");

    exit(1);
  }

  status->supported = true;
  status->daemon_pid = pid;
  status->daemon_running = true;

  return true;
}

#define CHECK_DAEMON_EXIT(abi)                                    \
  if (status##abi.supported && pid == status##abi.daemon_pid) {   \
    char status_str[64];                                          \
    parse_status(sigchld_status, status_str, sizeof(status_str)); \
                                                                  \
    LOGW("daemon" #abi " pid %d exited: %s", pid, status_str);    \
    status##abi.daemon_running = false;                           \
                                                                  \
    char *new_error_info = strdup(status_str);                \
    if (!new_error_info) {                                        \
      LOGE("malloc daemon" #abi " error info failed");            \
      free(status##abi.daemon_error_info);                         \
      status##abi.daemon_error_info = NULL;                        \
      update_status(NULL);                                         \
      continue;                                                    \
    }                                                             \
    free(status##abi.daemon_error_info);                          \
    status##abi.daemon_error_info = new_error_info;               \
    update_status(NULL);                                          \
                                                                  \
    continue;                                                     \
  }

#define PRE_INJECT_64                                                   \
  if (zygote_program_is_primary(program)) {                            \
    tracer = "./bin/zygisk-ptrace64";                                    \
    if (should_stop_inject64()) {                                        \
      LOGW("64-bit Zygote restarted too many times, stop injecting");    \
      request_stop_tracing("64-bit Zygote crashed");                    \
      break;                                                             \
    }                                                                     \
    if (!ensure_daemon_created(true)) {                                  \
      LOGW("ReZygiskd 64-bit not running, stop injecting");              \
      request_stop_tracing("ReZygiskd not running");                    \
      break;                                                             \
    }                                                                     \
  }

/*
 * If launching the replacement tracer fails, the detached Zygote is still
 * job-control stopped. Prefer pidfd; on kernels without pidfd, a final
 * starttime check followed by SIGCONT is a non-destructive recovery fallback.
 */
static void resume_failed_tracer_target(pid_t pid,
                                        unsigned long long expected_starttime) {
  if (rz_pidfd_signal_checked(pid, expected_starttime, SIGCONT)) return;

  int signal_errno = errno;
  if (signal_errno != ENOSYS && signal_errno != EPERM) {
    LOGW("Cannot resume failed tracer target %d through pidfd: %s",
         pid, strerror(signal_errno));
    return;
  }

  unsigned long long current_starttime = 0;
  if (!rz_read_proc_starttime(pid, &current_starttime) ||
      current_starttime != expected_starttime) {
    LOGW("Refusing SIGCONT fallback for changed tracer target %d", pid);
    return;
  }

  if (kill(pid, SIGCONT) == -1) {
    PLOGE("SIGCONT fallback for tracer target %d", pid);
  }
}

static bool monitor_read_proc_stat(pid_t pid, struct monitor_proc_stat *result) {
  char path[64];
  int n = snprintf(path, sizeof(path), "/proc/%d/stat", pid);
  if (n < 0 || (size_t)n >= sizeof(path)) return false;

  FILE *fp = fopen(path, "r");
  if (fp == NULL) return false;

  /*
   * comm is a parenthesized field and may contain whitespace, including a
   * newline. Read the complete proc record instead of stopping at its first
   * newline as fgets() would.
   */
  char line[4096];
  size_t length = fread(line, 1, sizeof(line) - 1, fp);
  bool read_ok = !ferror(fp) && feof(fp);
  fclose(fp);
  if (!read_ok || length == sizeof(line) - 1) return false;
  line[length] = '\0';

  return monitor_parse_proc_stat(line, result);
}

/*
 * A monitor started after KernelSU LKM late-load cannot observe the original
 * zygote fork: init and app_process64 already exist before PTRACE_O_TRACEFORK
 * is installed. Once init is seized, respawn only the earliest-started ARM64
 * app_process that is a direct init child. Normal boot finds none, while
 * late-load gets a fresh init-managed zygote whose fork is handled normally.
 */
static void respawn_stale_zygote(void) {
  DIR *proc = opendir("/proc");
  if (proc == NULL) {
    PLOGE("opendir /proc for late-load scan");
    return;
  }

  pid_t stale_zygote = 0;
  unsigned long long stale_starttime = ULLONG_MAX;
  struct dirent *entry;
  while ((entry = readdir(proc)) != NULL) {
    if (entry->d_name[0] < '0' || entry->d_name[0] > '9') continue;

    char *end = NULL;
    long value = strtol(entry->d_name, &end, 10);
    if (end == entry->d_name || *end != '\0' || value <= 1 || value > INT_MAX) continue;

    pid_t pid = (pid_t)value;
    struct monitor_proc_stat proc_stat;
    if (!monitor_read_proc_stat(pid, &proc_stat) || proc_stat.parent != 1) continue;

    char program[PATH_MAX];
    if (get_program(pid, program, sizeof(program)) == -1) continue;
    if (!zygote_program_is_primary(program)) continue;
    if (!is_arm64_process(pid)) continue;

    if (stale_zygote == 0 || proc_stat.starttime < stale_starttime ||
        (proc_stat.starttime == stale_starttime && pid < stale_zygote)) {
      stale_zygote = pid;
      stale_starttime = proc_stat.starttime;
    }
  }

  closedir(proc);
  if (stale_zygote == 0) return;

  /*
   * Revalidate the candidate, then bind the signal to its pidfd. The helper
   * checks starttime again after pidfd_open(), closing the PID-reuse window.
   * Older kernels without pidfd support fail closed: late-load remains active
   * but does not risk killing an unrelated process.
   */
  struct monitor_proc_stat current_stat;
  char program[PATH_MAX];
  if (!monitor_read_proc_stat(stale_zygote, &current_stat) ||
      current_stat.parent != 1 ||
      current_stat.starttime != stale_starttime ||
      get_program(stale_zygote, program, sizeof(program)) == -1 ||
      !zygote_program_is_primary(program) ||
      !is_arm64_process(stale_zygote)) {
    LOGW("late-load zygote candidate %d changed during scan; not restarting", stale_zygote);
    return;
  }

  LOGW("late-load: restarting earliest existing ARM64 zygote pid %d (starttime %llu) so init can create an injectable instance",
       stale_zygote, stale_starttime);
  if (!rz_pidfd_signal_checked(stale_zygote, stale_starttime, SIGKILL)) {
    LOGW("pidfd signal failed for late-load zygote %d; refusing unsafe PID-based fallback: %s",
         stale_zygote, strerror(errno));
  }
}


int sigchld_signal_fd;
struct signalfd_siginfo sigchld_fdsi;
int sigchld_status;

pid_t *sigchld_process;
size_t sigchld_process_count = 0;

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

bool sigchld_listener_init() {
  sigchld_process = NULL;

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
      if (errno == EINTR) continue;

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
    while ((pid = waitpid(-1, &sigchld_status, __WALL | WNOHANG)) != 0) {
      if (pid == -1) {
        if (errno == EINTR) continue;
        if (tracing_state == STOPPED && errno == ECHILD) break;
        PLOGE("waitpid");
        break;
      }

      if (pid == 1) {
        if (STOPPED_WITH(SIGTRAP, PTRACE_EVENT_FORK)) {
          long child_pid;

          ptrace(PTRACE_GETEVENTMSG, pid, 0, &child_pid);

          LOGV("Forked %ld", child_pid);
        } else if (STOPPED_WITH(SIGTRAP, PTRACE_EVENT_STOP) && tracing_state == STOPPING) {
          if (ptrace(PTRACE_DETACH, 1, 0, 0) == -1) {
            PLOGE("failed to detach init");

            /* Resume tracing if detach failed; never report a stopped monitor falsely. */
            if (ptrace(PTRACE_CONT, 1, 0, 0) == -1) {
              PLOGE("failed to resume init after detach failure");
            } else {
              tracing_state = monitor_state_transition(tracing_state, MONITOR_STATE_START);
              monitor_stop_reason = NULL;
            }
          } else {
            tracing_state = monitor_state_transition(tracing_state, MONITOR_STATE_STOPPED_EVENT);
            LOGI("Stopped tracing init");
          }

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

      pid_t state = 0;
      for (size_t i = 0; i < sigchld_process_count; i++) {
        if (sigchld_process[i] != pid) continue;

        state = sigchld_process[i];

        break;
      }

      if (state == 0) {
        LOGV("New process %d attached", pid);

        for (size_t i = 0; i < sigchld_process_count; i++) {
          if (sigchld_process[i] != 0) continue;

          sigchld_process[i] = pid;

          goto ptrace_process;
        }

        pid_t *new_sigchld_process = (pid_t *)realloc(sigchld_process, sizeof(pid_t) * (sigchld_process_count + 1));
        if (new_sigchld_process == NULL) {
          PLOGE("realloc sigchld_process");

          /* Do not leave an untracked ptrace child stopped indefinitely on OOM. */
          if (WIFSTOPPED(sigchld_status) && ptrace(PTRACE_DETACH, pid, 0, 0) == -1)
            PLOGE("detach untracked process %d after allocation failure", pid);

          continue;
        }
        sigchld_process = new_sigchld_process;

        sigchld_process[sigchld_process_count] = pid;
        sigchld_process_count++;

        ptrace_process:

        ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_TRACEEXEC);
        ptrace(PTRACE_CONT, pid, 0, 0);

        continue;
      } else {
        if (STOPPED_WITH(SIGTRAP, PTRACE_EVENT_EXEC)) {
          char program[PATH_MAX];
          if (get_program(pid, program, sizeof(program)) == -1) {
            LOGW("failed to get program %d", pid);
          } else {
            LOGV("%d program %s", pid, program);

            const char *tracer = NULL;

          do {
            if (tracing_state != TRACING) {
              LOGD("Stopped injecting %d because status is not set to tracing", pid);

              break;
            }

            PRE_INJECT_64

            if (tracer != NULL) {
              struct monitor_proc_stat target_stat;
              if (!monitor_read_proc_stat(pid, &target_stat)) {
                LOGW("Cannot capture process identity before tracing %d", pid);
                break;
              }

              LOGD("Stopping %d (program: %s, tracer: %s)", pid, program, tracer);

              if (kill(pid, SIGSTOP) == -1) {
                PLOGE("SIGSTOP target %d", pid);
                break;
              }
              if (ptrace(PTRACE_CONT, pid, 0, 0) == -1) {
                PLOGE("PTRACE_CONT target %d before tracer handoff", pid);
                if (ptrace(PTRACE_DETACH, pid, 0, SIGCONT) == -1)
                  PLOGE("detach target %d after continue failure", pid);
                break;
              }

              pid_t waited;
              do {
                waited = waitpid(pid, &sigchld_status, __WALL);
              } while (waited == -1 && errno == EINTR);

              if (waited != pid || !STOPPED_WITH(SIGSTOP, 0)) {
                LOGE("Failed to stop process %d for tracer handoff", pid);
                if (waited == pid && WIFSTOPPED(sigchld_status)) {
                  int stop_signal = WSTOPSIG(sigchld_status);
                  if (ptrace(PTRACE_DETACH, pid, 0, stop_signal) == -1) {
                    int detach_errno = errno;
                    LOGE("detach process %d after unexpected stop failed: %s",
                         pid, strerror(detach_errno));
                    if (detach_errno != ESRCH &&
                        ptrace(PTRACE_CONT, pid, 0, stop_signal) == -1) {
                      PLOGE("resume process %d after detach failure", pid);
                    }
                  }
                }
                break;
              }

              struct monitor_proc_stat stopped_stat;
              if (!monitor_read_proc_stat(pid, &stopped_stat) ||
                  stopped_stat.starttime != target_stat.starttime) {
                LOGW("Process %d changed identity before tracer handoff", pid);
                if (ptrace(PTRACE_DETACH, pid, 0, SIGCONT) == -1)
                  PLOGE("detach changed process %d", pid);
                break;
              }

              LOGD("Detaching %d", pid);
              if (ptrace(PTRACE_DETACH, pid, 0, SIGSTOP) == -1) {
                int detach_errno = errno;
                LOGE("PTRACE_DETACH target %d before tracer handoff failed: %s",
                     pid, strerror(detach_errno));
                if (detach_errno != ESRCH &&
                    ptrace(PTRACE_CONT, pid, 0, SIGCONT) == -1) {
                  PLOGE("resume target %d after detach failure", pid);
                }
                break;
              }

              {
                char pid_str[32];
                char starttime_str[32];
                snprintf(pid_str, sizeof(pid_str), "%d", pid);
                snprintf(starttime_str, sizeof(starttime_str), "%llu",
                         target_stat.starttime);

                sigchld_status = 0;
                int p = fork_dont_care();

                if (p == 0) {
                  LOGI("exec tracer command: %s trace %s", tracer, pid_str);

                  /* INFO: Only restart companions if it's not the first time. */
                  if (zygote_program_is_primary(program) && count_zygote64 > 1) {
                    execl(tracer, basename(tracer), "trace", pid_str,
                          "--starttime", starttime_str, "--restart", NULL);
                  } else {
                    execl(tracer, basename(tracer), "trace", pid_str,
                          "--starttime", starttime_str, NULL);
                  }

                  PLOGE("exec");
                  resume_failed_tracer_target(pid, target_stat.starttime);
                  _exit(1);
                } else if (p == -1) {
                  PLOGE("fork");
                  resume_failed_tracer_target(pid, target_stat.starttime);
                }
              }
            }
          } while (false);
          }
        } else {
          char status_str[64];
          parse_status(sigchld_status, status_str, sizeof(status_str));

          LOGW("process %d received unknown sigchld_status %s", pid, status_str);
        }

        for (size_t i = 0; i < sigchld_process_count; i++) {
          if (sigchld_process[i] != pid) continue;

          sigchld_process[i] = 0;

          break;
        }

        if (WIFSTOPPED(sigchld_status)) {
          LOGV("detach process %d", pid);

          ptrace(PTRACE_DETACH, pid, 0, 0);
        }
      }
    }
  }
}

void sigchld_listener_stop() {
  if (sigchld_signal_fd >= 0) close(sigchld_signal_fd);
  sigchld_signal_fd = -1;

  if (sigchld_process != NULL) free(sigchld_process);
  sigchld_process = NULL;
  sigchld_process_count = 0;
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

/* Emit one JSON string value; never interpolate untrusted text into JSON syntax. */
static void write_json_string(FILE *out, const char *value) {
  fputc('"', out);
  if (value != NULL) {
    for (const unsigned char *p = (const unsigned char *)value; *p != '\0'; ++p) {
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
          break;
      }
    }
  }
  fputc('"', out);
}

/* Module IDs are received from the daemon and shown on the root-manager card. */
static void build_module_text(char *dst, size_t cap) {
  dst[0] = '\0';
  if (environment_information64.modules == NULL || environment_information64.modules_len == 0) return;

  append_text(dst, cap, "Modules: ");
  bool first = true;
  for (uint32_t i = 0; i < environment_information64.modules_len; i++) {
    const char *name = environment_information64.modules[i];
    if (name == NULL || name[0] == '\0') continue;

    if (!first) append_text(dst, cap, ", ");
    append_text(dst, cap, name);
    first = false;
  }

  if (first) dst[0] = '\0';
  else append_text(dst, cap, " · ");
}

#define WRITE_STATUS_ABI(suffix)                                                     \
  if (status ## suffix.supported) {                                                  \
    append_text(status_text, sizeof(status_text), ", ReZygisk " # suffix "-bit: ");                            \
                                                                                     \
    if (tracing_state != TRACING) append_text(status_text, sizeof(status_text), "❌");                         \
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
    case TRACING: {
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

  if (environment_information64.root_impl || environment_information32.root_impl) {
    char json_tmp[PATH_MAX];
    FILE *json = open_status_file("/data/adb/rezygisk/state.json", json_tmp, sizeof(json_tmp));
    if (json == NULL) {
      PLOGE("failed to open state.json");

      return false;
    }

    fprintf(json, "{\n");
    fprintf(json, "  \"root\": ");
    write_json_string(json, environment_information64.root_impl ? environment_information64.root_impl : environment_information32.root_impl);
    fprintf(json, ",\n");

    fprintf(json, "  \"monitor\": {\n");
    fprintf(json, "    \"state\": \"%d\"", tracing_state);
    if (monitor_stop_reason) {
      fprintf(json, ",\n    \"reason\": ");
      write_json_string(json, monitor_stop_reason);
      fprintf(json, ",\n");
    }
    else fprintf(json, "\n");

    if (status64.supported || status32.supported)
      fprintf(json, "  },\n");
    else
      fprintf(json, "  }\n");


    if (status64.supported || status32.supported) {
      fprintf(json, "  \"rezygiskd\": {\n");
      if (status64.supported) {
        fprintf(json, "    \"64\": {\n");
        fprintf(json, "      \"state\": %d,\n", status64.daemon_running);
        if (status64.daemon_error_info) {
          fprintf(json, "      \"reason\": ");
          write_json_string(json, status64.daemon_error_info);
          fprintf(json, ",\n");
        }
        fprintf(json, "      \"modules\": [");

        if (environment_information64.modules) for (uint32_t i = 0; i < environment_information64.modules_len; i++) {
          if (i > 0) fprintf(json, ", ");
          write_json_string(json, environment_information64.modules[i]);
        }

        fprintf(json, "]\n");
        fprintf(json, "    }");
        if (status32.supported) fprintf(json, ",\n");
        else fprintf(json, "\n");
      }

      if (status32.supported) {
        fprintf(json, "    \"32\": {\n");
        fprintf(json, "      \"state\": %d,\n", status32.daemon_running);
        if (status32.daemon_error_info) {
          fprintf(json, "      \"reason\": ");
          write_json_string(json, status32.daemon_error_info);
          fprintf(json, ",\n");
        }
        fprintf(json, "      \"modules\": [");

        if (environment_information32.modules) for (uint32_t i = 0; i < environment_information32.modules_len; i++) {
          if (i > 0) fprintf(json, ", ");
          write_json_string(json, environment_information32.modules[i]);
        }

        fprintf(json, "]\n");
        fprintf(json, "    }\n");
      }

      fprintf(json, "  },\n");

      fprintf(json, "  \"zygote\": {\n");
      if (status64.supported) {
        fprintf(json, "    \"64\": %d", status64.zygote_injected);
        if (status32.supported && status32.zygote_injected) fprintf(json, ",\n");
        else fprintf(json, "\n");
      }
      if (status32.supported && status32.zygote_injected) {
        fprintf(json, "    \"32\": %d\n", status32.zygote_injected);
      }
      fprintf(json, "  }\n");
    }

    fprintf(json, "}\n");

    if (!commit_status_file(json, json_tmp, "/data/adb/rezygisk/state.json")) return false;
  } else {
    if (remove("/data/adb/rezygisk/state.json") == -1) {
      PLOGE("failed to remove state.json");
    }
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

  /* Bring up every failure-prone listener before seizing init. */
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

  /* Do not leave init seized if listener setup failed. */
  if (!claim_init_tracer()) {
    rezygiskd_listener_stop();
    sigchld_listener_stop();
    monitor_events_destroy();
    exit(1);
  }

  /* Block SIGCHLD and register signalfd before killing a pre-existing zygote.
   * Otherwise a late-load exit can race the listener setup and its ptrace wait
   * notification may not wake the event loop. The queued signalfd event is
   * consumed once monitor_events_loop() starts. */
  respawn_stale_zygote();

  monitor_events_loop();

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
