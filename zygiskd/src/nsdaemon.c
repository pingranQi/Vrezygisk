#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <linux/limits.h>

#include "nsdaemon.h"
#include "utils.h"

/*
 * Persistent CleanNs daemon (design reference: NyaZygisk nsdaemon).
 * Holds a private MS_SLAVE | MS_REC mount namespace and watches
 * /proc/self/mountinfo with POLLERR | POLLPRI so newly propagated root
 * mounts are detached without issuing umount2() from inside libzygisk.so.
 */
bool nsdaemon_susfs_active(void) {
  static int cached = -1;
  if (cached != -1) return cached == 1;

  /* Common KernelSU SUSFS sysfs/proc markers; read-only, no root ioctl side effects. */
  static const char *const susfs_markers[] = {
    "/data/adb/modules/susfs4ksu",
    "/sys/kernel/susfs",
    "/proc/susfs_version",
    NULL
  };

  for (size_t i = 0; susfs_markers[i] != NULL; ++i) {
    if (access(susfs_markers[i], F_OK) == 0) {
      cached = 1;
      LOGI("nsdaemon: SUSFS marker detected (%s); avoiding redundant detach",
           susfs_markers[i]);
      return true;
    }
  }

  cached = 0;
  return false;
}

static void nsdaemon_loop(struct root_impl impl, int ready_fd) {
  (void)prctl(PR_SET_PDEATHSIG, SIGTERM);

  bool susfs = nsdaemon_susfs_active();
  if (!susfs) {
    if (!umount_root(impl)) {
      LOGE("nsdaemon: initial umount_root failed");
      uint8_t failed = 0;
      (void)write(ready_fd, &failed, sizeof(failed));
      close(ready_fd);
      _exit(1);
    }
  }

  uint8_t ready = 1;
  ssize_t w;
  do {
    w = write(ready_fd, &ready, sizeof(ready));
  } while (w == -1 && errno == EINTR);
  close(ready_fd);

  int mfd = open("/proc/self/mountinfo", O_RDONLY | O_CLOEXEC);
  if (mfd == -1) {
    LOGE("nsdaemon: open /proc/self/mountinfo failed: %s", strerror(errno));
    _exit(1);
  }

  struct pollfd pfd = {
    .fd = mfd,
    .events = POLLERR | POLLPRI,
    .revents = 0
  };

  for (;;) {
    int rc = poll(&pfd, 1, -1);
    if (rc == -1) {
      if (errno == EINTR) continue;
      LOGE("nsdaemon: poll failed: %s", strerror(errno));
      break;
    }
    if ((pfd.revents & (POLLERR | POLLPRI)) == 0) continue;

    /* Re-drain mountinfo notification before cleaning. */
    char drain[256];
    (void)lseek(mfd, 0, SEEK_SET);
    while (read(mfd, drain, sizeof(drain)) > 0) {}

    if (!susfs) (void)umount_root(impl);
  }

  close(mfd);
  _exit(0);
}

pid_t nsdaemon_start(pid_t target_pid, struct root_impl impl, int *out_ns_fd) {
  if (out_ns_fd == NULL) return -1;
  *out_ns_fd = -1;

  int sv[2];
  if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == -1) {
    LOGE("nsdaemon: socketpair failed: %s", strerror(errno));
    return -1;
  }

  pid_t pid = fork();
  if (pid < 0) {
    LOGE("nsdaemon: fork failed: %s", strerror(errno));
    close(sv[0]);
    close(sv[1]);
    return -1;
  }

  if (pid == 0) {
    close(sv[0]);
    if (!switch_mount_namespace(target_pid) ||
        unshare(CLONE_NEWNS) == -1 ||
        mount(NULL, "/", NULL, MS_REC | MS_SLAVE, NULL) == -1) {
      uint8_t failed = 0;
      (void)write(sv[1], &failed, sizeof(failed));
      close(sv[1]);
      _exit(1);
    }
    nsdaemon_loop(impl, sv[1]);
  }

  close(sv[1]);
  uint8_t ok = 0;
  ssize_t r;
  do {
    r = read(sv[0], &ok, sizeof(ok));
  } while (r == -1 && errno == EINTR);
  close(sv[0]);

  if (r != (ssize_t)sizeof(ok) || ok != 1) {
    LOGE("nsdaemon: child did not report ready");
    int status = 0;
    (void)kill(pid, SIGTERM);
    (void)waitpid(pid, &status, 0);
    return -1;
  }

  char ns_path[PATH_MAX];
  int plen = snprintf(ns_path, sizeof(ns_path), "/proc/%d/ns/mnt", (int)pid);
  if (plen < 0 || (size_t)plen >= sizeof(ns_path)) {
    (void)kill(pid, SIGTERM);
    int status = 0;
    (void)waitpid(pid, &status, 0);
    return -1;
  }

  int ns_fd = open(ns_path, O_RDONLY | O_CLOEXEC);
  if (ns_fd == -1) {
    LOGE("nsdaemon: open %s failed: %s", ns_path, strerror(errno));
    (void)kill(pid, SIGTERM);
    int status = 0;
    (void)waitpid(pid, &status, 0);
    return -1;
  }

  *out_ns_fd = ns_fd;
  LOGI("nsdaemon: started pid=%d (ns_fd=%d)", (int)pid, ns_fd);
  return pid;
}

void nsdaemon_stop(pid_t *pid_slot, int *ns_fd_slot) {
  if (ns_fd_slot != NULL && *ns_fd_slot >= 0) {
    close(*ns_fd_slot);
    *ns_fd_slot = -1;
  }
  if (pid_slot != NULL && *pid_slot > 0) {
    (void)kill(*pid_slot, SIGTERM);
    int status = 0;
    while (waitpid(*pid_slot, &status, 0) == -1 && errno == EINTR) {}
    *pid_slot = -1;
  }
}
