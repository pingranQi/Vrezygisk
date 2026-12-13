#ifndef VREZYGISK_PIDFD_UTILS_H
#define VREZYGISK_PIDFD_UTILS_H

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#include <asm/unistd.h>

#if !defined(SYS_pidfd_open) && defined(__NR_pidfd_open)
  #define SYS_pidfd_open __NR_pidfd_open
#endif
#if !defined(SYS_pidfd_send_signal) && defined(__NR_pidfd_send_signal)
  #define SYS_pidfd_send_signal __NR_pidfd_send_signal
#endif

#include "proc_stat.h"

/*
 * Capture field 22 (starttime) before an operation that may outlive the PID's
 * original process. This identity token is checked again after pidfd_open().
 */
static inline bool rz_read_proc_starttime(pid_t pid, unsigned long long *starttime) {
  if (pid <= 0 || starttime == NULL) {
    errno = EINVAL;
    return false;
  }

  char path[64];
  int path_len = snprintf(path, sizeof(path), "/proc/%d/stat", pid);
  if (path_len < 0 || (size_t)path_len >= sizeof(path)) {
    errno = ENAMETOOLONG;
    return false;
  }

  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd == -1) return false;

  char line[4096];
  size_t used = 0;
  bool ok = false;
  while (used < sizeof(line) - 1) {
    ssize_t n = read(fd, line + used, sizeof(line) - 1 - used);
    if (n == 0) {
      ok = true;
      break;
    }
    if (n < 0) {
      if (errno == EINTR) continue;
      break;
    }
    used += (size_t)n;
  }
  int saved_errno = errno;
  close(fd);
  errno = saved_errno;

  if (!ok || used == sizeof(line) - 1) {
    if (ok) errno = EOVERFLOW;
    return false;
  }

  line[used] = '\0';
  struct monitor_proc_stat stat;
  if (!monitor_parse_proc_stat(line, &stat)) return false;

  *starttime = stat.starttime;
  return true;
}

/*
 * Signal only the process represented by the expected (PID, starttime) pair.
 * Kernels without pidfd support fail closed instead of falling back to kill().
 */
static inline bool rz_pidfd_signal_checked(pid_t pid,
                                           unsigned long long expected_starttime,
                                           int signal_number) {
#if defined(SYS_pidfd_open) && defined(SYS_pidfd_send_signal)
  int pidfd = (int)syscall(SYS_pidfd_open, pid, 0);
  if (pidfd == -1) return false;

  unsigned long long current_starttime = 0;
  if (!rz_read_proc_starttime(pid, &current_starttime)) {
    int saved_errno = errno;
    close(pidfd);
    errno = saved_errno;
    return false;
  }
  if (current_starttime != expected_starttime) {
    close(pidfd);
    errno = ESRCH;
    return false;
  }

  int ret = (int)syscall(SYS_pidfd_send_signal, pidfd, signal_number, NULL, 0);
  int saved_errno = errno;
  close(pidfd);
  errno = saved_errno;
  return ret == 0;
#else
  (void)pid;
  (void)expected_starttime;
  (void)signal_number;
  errno = ENOSYS;
  return false;
#endif
}

#endif /* VREZYGISK_PIDFD_UTILS_H */
