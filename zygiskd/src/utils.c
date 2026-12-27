#include <stdio.h>\n#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

#include <fcntl.h>
#include <poll.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>

#include <linux/limits.h>
#include <sched.h>
#include <unistd.h>

#include "root_impl/common.h"
#include "root_impl/kernelsu.h"

#include "utils.h"
#include "mountinfo_parser.h"

bool switch_mount_namespace(pid_t pid) {
  char path[PATH_MAX];
  snprintf(path, sizeof(path), "/proc/%d/ns/mnt", pid);

  int nsfd = open(path, O_RDONLY | O_CLOEXEC);
  if (nsfd == -1) {
    LOGE("Failed to open nsfd: %s", strerror(errno));

    return false;
  }

  if (setns(nsfd, CLONE_NEWNS) == -1) {
    LOGE("Failed to setns: %s", strerror(errno));

    close(nsfd);

    return false;
  }

  close(nsfd);

  return true;
}

int __system_property_get(const char *, char *);

void get_property(const char *restrict name, char *restrict output) {
  __system_property_get(name, output);
}

void set_socket_create_context(const char *restrict context) {
  FILE *sockcreate = fopen("/proc/thread-self/attr/sockcreate", "w");
  if (sockcreate == NULL) {
    LOGE("Failed to open sockcreate with %d: %s. Retrying with tid.", errno, strerror(errno));

    goto fail;
  }

  if (fwrite(context, 1, strlen(context), sockcreate) != strlen(context)) {
    LOGE("Failed to write to sockcreate with %d: %s. Retrying with tid.", errno, strerror(errno));

    fclose(sockcreate);

    goto fail;
  }

  fclose(sockcreate);

  return;

  fail:
    ;
    char path[PATH_MAX];
    snprintf(path, PATH_MAX, "/proc/self/task/%d/attr/sockcreate", gettid());

    sockcreate = fopen(path, "w");
    if (sockcreate == NULL) {
      LOGE("Failed to open tid sockcreate with %d: %s", errno, strerror(errno));

      return;
    }

    if (fwrite(context, 1, strlen(context), sockcreate) != strlen(context)) {
      LOGE("Failed to write to tid sockcreate with %d: %s", errno, strerror(errno));

      fclose(sockcreate);

      return;
    }

    fclose(sockcreate);
}

static bool get_current_attr(char *restrict output, size_t size) {
  if (output == NULL || size < 2) {
    errno = EINVAL;
    return false;
  }

  FILE *current = fopen("/proc/self/attr/current", "r");
  if (current == NULL) {
    LOGE("fopen: %s", strerror(errno));
    return false;
  }

  /* Leave one byte for NUL even when the procfs record fills the buffer. */
  size_t ret = fread(output, 1, size - 1, current);
  bool read_error = ferror(current) != 0;
  bool close_error = fclose(current) != 0;
  if (read_error || close_error) {
    LOGE("Failed reading /proc/self/attr/current: %s", strerror(errno));
    return false;
  }

  output[ret] = '\0';
  return true;
}

void unix_datagram_sendto(const char *restrict path, const void *restrict buf, size_t len) {
  char current_attr[PATH_MAX];
  if (!get_current_attr(current_attr, sizeof(current_attr))) {
    LOGE("Failed to get current attribute");

    return;
  }

  set_socket_create_context(current_attr);

  if (strlen(path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
    LOGE("unix datagram path is too long: %s", path);
    set_socket_create_context("u:r:zygote:s0");
    return;
  }

  struct sockaddr_un addr = {
    .sun_family = AF_UNIX
  };
  strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);

  int socket_fd = socket(AF_UNIX, SOCK_DGRAM, 0);
  if (socket_fd == -1) {
    LOGE("socket: %s", strerror(errno));

    set_socket_create_context("u:r:zygote:s0");

    return;
  }

  if (connect(socket_fd, (struct sockaddr *)&addr, sizeof(addr)) == -1) {
    LOGE("connect: %s", strerror(errno));

    close(socket_fd);

    set_socket_create_context("u:r:zygote:s0");

    return;
  }

  if (sendto(socket_fd, buf, len, 0, (struct sockaddr *)&addr, sizeof(addr)) == -1) {
    LOGE("sendto: %s", strerror(errno));

    close(socket_fd);

    set_socket_create_context("u:r:zygote:s0");

    return;
  }

  set_socket_create_context("u:r:zygote:s0");

  close(socket_fd);
}

int chcon(const char *restrict path, const char *context) {
  return lsetxattr(path, "security.selinux", context, strlen(context) + 1, 0);
}

int unix_listener_from_path(const char *restrict path) {
  if (remove(path) == -1 && errno != ENOENT) {
    LOGE("remove: %s", strerror(errno));

    return -1;
  }

  int socket_fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (socket_fd == -1) {
    LOGE("socket: %s", strerror(errno));

    return -1;
  }

  if (strlen(path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
    LOGE("unix listener path is too long: %s", path);
    close(socket_fd);
    return -1;
  }

  struct sockaddr_un addr = {
    .sun_family = AF_UNIX
  };
  strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);

  if (bind(socket_fd, (struct sockaddr *)&addr, sizeof(struct sockaddr_un)) == -1) {
    LOGE("bind: %s", strerror(errno));

    close(socket_fd);

    return -1;
  }

  if (listen(socket_fd, 2) == -1) {
    LOGE("listen: %s", strerror(errno));

    close(socket_fd);

    return -1;
  }

  if (chcon(path, "u:object_r:zygisk_file:s0") == -1)
    LOGW("chcon (non-fatal): %s", strerror(errno));

  return socket_fd;
}

ssize_t write_fd(int fd, int sendfd) {
  char cmsgbuf[CMSG_SPACE(sizeof(int))];
  char payload = 0;

  struct iovec iov = {
    .iov_base = &payload,
    .iov_len = sizeof(payload)
  };

  struct msghdr msg = {
    .msg_iov = &iov,
    .msg_iovlen = 1,
    .msg_control = cmsgbuf,
    .msg_controllen = sizeof(cmsgbuf)
  };

  struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
  cmsg->cmsg_len = CMSG_LEN(sizeof(int));
  cmsg->cmsg_level = SOL_SOCKET;
  cmsg->cmsg_type = SCM_RIGHTS;
  memcpy(CMSG_DATA(cmsg), &sendfd, sizeof(int));

  ssize_t ret;
  do {
    ret = sendmsg(fd, &msg, MSG_NOSIGNAL);
  } while (ret == -1 && errno == EINTR);
  if (ret == -1) {
    LOGE("sendmsg: %s", strerror(errno));
    return -1;
  }
  if (ret != (ssize_t)sizeof(payload)) {
    LOGE("sendmsg transferred an incomplete fd payload (%zd)", ret);
    return -1;
  }
  return ret;
}

int read_fd(int fd) {
  char cmsgbuf[CMSG_SPACE(sizeof(int))];
  char payload = 0;
  struct iovec iov = {
    .iov_base = &payload,
    .iov_len = sizeof(payload)
  };
  struct msghdr msg = {
    .msg_iov = &iov,
    .msg_iovlen = 1,
    .msg_control = cmsgbuf,
    .msg_controllen = sizeof(cmsgbuf)
  };

  ssize_t ret;
  do {
    ret = recvmsg(fd, &msg, MSG_WAITALL | MSG_CMSG_CLOEXEC);
  } while (ret == -1 && errno == EINTR);
  if (ret == -1) {
    LOGE("recvmsg: %s", strerror(errno));
    return -1;
  }

  int received_fd = -1;
  size_t received_count = 0;
  for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
       cmsg != NULL; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
    if (cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS ||
        cmsg->cmsg_len < CMSG_LEN(0)) continue;

    size_t data_len = cmsg->cmsg_len - CMSG_LEN(0);
    if (data_len % sizeof(int) != 0) continue;

    size_t count = data_len / sizeof(int);
    const int *fds = (const int *)CMSG_DATA(cmsg);
    for (size_t i = 0; i < count; ++i) {
      if (received_count++ == 0) received_fd = fds[i];
      else close(fds[i]);
    }
  }

  if (ret != (ssize_t)sizeof(payload) ||
      (msg.msg_flags & MSG_CTRUNC) != 0 ||
      received_count != 1 || received_fd < 0) {
    if (received_fd >= 0) close(received_fd);
    LOGE("Failed to receive exactly one complete fd in read_fd");
    return -1;
  }

  return received_fd;
}

/* Complete stream I/O: read/write may legally transfer fewer bytes. */
static bool write_all(int fd, const void *data, size_t len) {
  const unsigned char *p = (const unsigned char *)data;
  size_t done = 0;
  while (done < len) {
    ssize_t n = write(fd, p + done, len - done);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return false;
    done += (size_t)n;
  }
  return true;
}

static bool read_all(int fd, void *data, size_t len) {
  unsigned char *p = (unsigned char *)data;
  size_t done = 0;
  while (done < len) {
    ssize_t n = read(fd, p + done, len - done);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return false; /* EOF before the complete field */
    done += (size_t)n;
  }
  return true;
}

#define write_func(type)                                      \
  ssize_t write_## type(int fd, type val) {                   \
    if (!write_all(fd, &val, sizeof(type))) return -1;         \
    return (ssize_t)sizeof(type);                             \
  }

#define read_func(type)                                       \
  ssize_t read_## type(int fd, type *val) {                   \
    if (val == NULL || !read_all(fd, val, sizeof(type)))       \
      return -1;                                               \
    return (ssize_t)sizeof(type);                             \
  }

write_func(size_t)
read_func(size_t)

write_func(uint32_t)
read_func(uint32_t)

write_func(uint8_t)
read_func(uint8_t)

ssize_t write_string(int fd, const char *restrict str) {
  if (str == NULL) {
    errno = EINVAL;
    return -1;
  }

  size_t str_len = strlen(str);
  if (str_len > (size_t)SSIZE_MAX) {
    errno = EOVERFLOW;
    return -1;
  }
  if (!write_all(fd, &str_len, sizeof(str_len)) ||
      !write_all(fd, str, str_len)) {
    LOGE("Failed to write complete string: %s", strerror(errno));
    return -1;
  }

  /* Preserve the historical return value: payload bytes, excluding length. */
  return (ssize_t)str_len;
}

ssize_t read_string(int fd, char *restrict buf, size_t buf_size) {
  if (buf == NULL || buf_size == 0) {
    errno = EINVAL;
    return -1;
  }

  size_t str_len = 0;
  if (!read_all(fd, &str_len, sizeof(str_len))) {
    LOGE("Failed to read complete string length: %s", strerror(errno));
    return -1;
  }

  /* Reserve one byte for NUL; this also rejects oversized peer-controlled lengths. */
  if (str_len >= buf_size || str_len > (size_t)SSIZE_MAX) {
    LOGE("String length exceeds destination buffer (%zu >= %zu).",
         str_len, buf_size);
    errno = EMSGSIZE;
    return -1;
  }

  if (!read_all(fd, buf, str_len)) {
    LOGE("Failed to read complete string payload: %s", strerror(errno));
    return -1;
  }

  buf[str_len] = '\0';
  return (ssize_t)str_len;
}

/* INFO: Cannot use restrict here as execv does not have restrict */
bool exec_command(char *restrict buf, size_t len, const char *restrict file, const char *const argv[]) {
  int link[2];
  pid_t pid;

  if (pipe(link) == -1) {
    LOGE("pipe: %s", strerror(errno));

    return false;
  }

  if ((pid = fork()) == -1) {
    LOGE("fork: %s", strerror(errno));

    close(link[0]);
    close(link[1]);

    return false;
  }

  if (pid == 0) {
    dup2(link[1], STDOUT_FILENO);
    close(link[0]);
    close(link[1]);

    /* NOTE: Sonarlint complains about a const qualifier drop here (c:S859),
               but this cast is deliberate and unavoidable.
    */
    execv(file, (char *const *)argv);

    LOGE("execv failed: %s", strerror(errno));
    _exit(1);
  } else {
    close(link[1]);

    if (len > 0) {
      ssize_t nbytes;
      do {
        nbytes = read(link[0], buf, len - 1);
      } while (nbytes == -1 && errno == EINTR);
      if (nbytes > 0) {
        while (nbytes > 0 && (buf[nbytes - 1] == '\n' || buf[nbytes - 1] == '\r'))
          nbytes--;
        buf[nbytes] = '\0';
      } else {
        buf[0] = '\0';
      }
    }

    int status = 0;
    while (waitpid(pid, &status, 0) == -1 && errno == EINTR) {}

    close(link[0]);
  }

  return true;
}

bool check_unix_socket(int fd, bool block) {
  struct pollfd pfd = {
    .fd = fd,
    .events = POLLIN,
    .revents = 0
  };

  int timeout = block ? -1 : 0;
  if (poll(&pfd, 1, timeout) == -1) {
    LOGE("poll: %s", strerror(errno));

    return false;
  }

  return pfd.revents & ~POLLIN ? false : true;
}

/* INFO: Cannot use restrict here as execv does not have restrict */
int non_blocking_execv(const char *restrict file, char *const argv[]) {
  int link[2];
  pid_t pid;

  if (pipe(link) == -1) {
    LOGE("pipe: %s", strerror(errno));

    return -1;
  }

  if ((pid = fork()) == -1) {
    LOGE("fork: %s", strerror(errno));

    close(link[0]);
    close(link[1]);

    return -1;
  }

  if (pid == 0) {
    dup2(link[1], STDOUT_FILENO);
    close(link[0]);
    close(link[1]);

    execv(file, argv);

    _exit(1);
  } else {
    close(link[1]);

    return link[0];
  }

  return -1;
}

void stringify_root_impl_name(struct root_impl impl, char *restrict output) {
  switch (impl.impl) {
    case None: {
      strcpy(output, "None");

      break;
    }
    case Multiple: {
      strcpy(output, "Multiple");

      break;
    }
    case KernelSU: {
      if (impl.variant == KOfficial) strcpy(output, "KernelSU");
      else strcpy(output, "KernelSU Next");

      break;
    }
    case APatch: {
      strcpy(output, "APatch");

      break;
    }
    case Magisk: {
      strcpy(output, "Magisk");

      break;
    }
  }
}

struct mountinfo {
  unsigned int id;
  char *root;
  char *target;
  char *source;
  bool shared;
  bool master;
  bool unbindable;
};

struct mountinfos {
  struct mountinfo *mounts;
  size_t length;
};

void free_mounts(struct mountinfos *restrict mounts) {
  if (mounts == NULL) return;
  for (size_t i = 0; i < mounts->length; i++) {
    free(mounts->mounts[i].root);
    free(mounts->mounts[i].target);
    free(mounts->mounts[i].source);
  }
  free(mounts->mounts);
  mounts->mounts = NULL;
  mounts->length = 0;
}

bool parse_mountinfo(const char *restrict pid, struct mountinfos *restrict mounts) {
  if (pid == NULL || mounts == NULL) return false;
  mounts->mounts = NULL;
  mounts->length = 0;

  char path[PATH_MAX];
  int path_len = snprintf(path, sizeof(path), "/proc/%s/mountinfo", pid);
  if (path_len < 0 || (size_t)path_len >= sizeof(path)) return false;

  FILE *file = fopen(path, "re");
  if (file == NULL) {
    LOGE("fopen %s: %s", path, strerror(errno));
    return false;
  }

  char *line = NULL;
  size_t line_cap = 0;
  bool ok = true;

  while (getline(&line, &line_cap, file) >= 0) {
    line[strcspn(line, "\n")] = '\0';
    char root[4096], target[4096], type[128], source[4096];
    unsigned int id = 0;

    bool shared = false, master = false, unbindable = false;
    if (!mountinfo_parse_propagation(line, &shared, &master, &unbindable) ||
        !mountinfo_split_line(line, &id, root, sizeof(root),
                              target, sizeof(target), type, sizeof(type),
                              source, sizeof(source))) {
      LOGE("Malformed or oversized mountinfo entry; refusing partial cleanup");
      ok = false;
      break;
    }

    struct mountinfo entry = {
      .id = id,
      .root = strdup(root),
      .target = strdup(target),
      .source = strdup(source),
      .shared = shared,
      .master = master,
      .unbindable = unbindable
    };
    if (entry.root == NULL || entry.target == NULL || entry.source == NULL) {
      free(entry.root);
      free(entry.target);
      free(entry.source);
      LOGE("Failed allocating parsed mountinfo entry");
      ok = false;
      break;
    }

    struct mountinfo *grown = realloc(mounts->mounts,
        (mounts->length + 1u) * sizeof(*mounts->mounts));
    if (grown == NULL) {
      free(entry.root);
      free(entry.target);
      free(entry.source);
      LOGE("Failed growing mountinfo array");
      ok = false;
      break;
    }
    mounts->mounts = grown;
    mounts->mounts[mounts->length++] = entry;
  }

  if (ferror(file)) {
    LOGE("Reading %s failed: %s", path, strerror(errno));
    ok = false;
  }
  free(line);
  fclose(file);

  if (!ok) free_mounts(mounts);
  return ok;
}

static int compare_mount_id_desc(const void *lhs, const void *rhs) {
  const struct mountinfo *a = *(const struct mountinfo *const *)lhs;
  const struct mountinfo *b = *(const struct mountinfo *const *)rhs;
  return (a->id < b->id) - (a->id > b->id);
}

bool umount_root(struct root_impl impl) {
  /* Caller has already entered the target PID's mount namespace. */
  struct mountinfos mounts = { 0 };
  if (!parse_mountinfo("self", &mounts)) {
    LOGE("Failed to parse mountinfo");
    return false;
  }

  const char *source_name = "magisk";
  if (impl.impl == KernelSU) source_name = "KSU";
  else if (impl.impl == APatch) source_name = "APatch";

  LOGI("[%s] Unmounting root", source_name);
  struct mountinfo **selected = NULL;
  size_t selected_count = 0;

  for (size_t i = 0; i < mounts.length; i++) {
    struct mountinfo *mount = &mounts.mounts[i];
    bool match_source = strcmp(mount->source, source_name) == 0 ||
        (impl.impl == Magisk && strcmp(mount->source, "worker") == 0);
    bool match_module_path =
        mountinfo_path_at_or_under(mount->target, "/data/adb/modules") ||
        mountinfo_path_at_or_under(mount->root, "/adb/modules");
    if (!match_source && !match_module_path) continue;

    /*
     * The clean namespace is recursively switched to slave before cleanup.
     * If a mount is still shared here, fail closed rather than detach a mount
     * whose peer-group propagation state is unexpected.
     */
    if (mount->shared) {
      LOGW("[%s] Skipping shared mount %s (mount id %u)",
           source_name, mount->target, mount->id);
      continue;
    }

    struct mountinfo **grown = realloc(selected,
        (selected_count + 1u) * sizeof(*selected));
    if (grown == NULL) {
      LOGE("[%s] Failed allocating selected mount list", source_name);
      free(selected);
      free_mounts(&mounts);
      return false;
    }
    selected = grown;
    selected[selected_count++] = mount;
  }

  /* Highest mount ID first, matching VexZygisk's stacked-mount ordering. */
  if (selected_count > 1)
    qsort(selected, selected_count, sizeof(*selected), compare_mount_id_desc);
  for (size_t i = 0; i < selected_count; i++) {
    const char *target = selected[i]->target;
    if (umount2(target, MNT_DETACH) == -1 && errno != EINVAL && errno != ENOENT) {
      LOGE("[%s] Failed to detach %s: %s", source_name, target, strerror(errno));
      continue;
    }
    LOGI("[%s] Detached %s", source_name, target);
  }

  free(selected);
  free_mounts(&mounts);
  /* Preserve the existing best-effort namespace contract: individual detach failures are logged. */
  return true;
}

int save_mns_fd(int pid, enum MountNamespaceState mns_state, struct root_impl impl) {
  static int clean_namespace_fd = -1;
  static int mounted_namespace_fd = -1;

  if (mns_state == Clean && clean_namespace_fd != -1) return clean_namespace_fd;
  if (mns_state == Mounted && mounted_namespace_fd != -1) return mounted_namespace_fd;

  int sockets[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == -1) {
    LOGE("socketpair: %s", strerror(errno));
    return -1;
  }

  int socket_parent = sockets[0];
  int socket_child = sockets[1];
  pid_t fork_pid = fork();
  if (fork_pid < 0) {
    LOGE("fork: %s", strerror(errno));
    close(socket_parent);
    close(socket_child);
    return -1;
  }

  if (fork_pid == 0) {
    close(socket_parent);
    int child_status = 1;

    if (!switch_mount_namespace(pid)) {
      LOGE("Failed to switch mount namespace");
      goto child_report_failure;
    }

    if (mns_state == Clean) {
      /*
       * A private copy alone is not enough: inherited shared mounts can
       * propagate detach operations back into the source namespace.
       */
      if (unshare(CLONE_NEWNS) == -1) {
        LOGE("unshare(CLONE_NEWNS): %s", strerror(errno));
        goto child_report_failure;
      }

      if (mount(NULL, "/", NULL, MS_REC | MS_SLAVE, NULL) == -1) {
        LOGE("mount(MS_REC | MS_SLAVE): %s", strerror(errno));
        goto child_report_failure;
      }

      if (!umount_root(impl)) {
        LOGE("Failed to umount root");
        goto child_report_failure;
      }
    }

    {
      uint8_t ready = 1;
      ssize_t written;
      do {
        written = write(socket_child, &ready, sizeof(ready));
      } while (written == -1 && errno == EINTR);
      if (written != (ssize_t)sizeof(ready)) {
        LOGE("Failed to publish namespace readiness: %s",
             written < 0 ? strerror(errno) : "short write");
        goto child_finalize;
      }
    }

    {
      uint8_t opened = 0;
      ssize_t received;
      do {
        received = read(socket_child, &opened, sizeof(opened));
      } while (received == -1 && errno == EINTR);
      if (received != (ssize_t)sizeof(opened) || opened != 1) {
        LOGE("Parent did not acknowledge namespace FD acquisition");
        goto child_finalize;
      }
    }

    child_status = 0;
    goto child_finalize;

child_report_failure:
    {
      uint8_t failed = 0;
      ssize_t written;
      do {
        written = write(socket_child, &failed, sizeof(failed));
      } while (written == -1 && errno == EINTR);
      if (written != (ssize_t)sizeof(failed))
        LOGE("Failed to report namespace setup failure: %s",
             written < 0 ? strerror(errno) : "short write");
    }

child_finalize:
    close(socket_child);
    _exit(child_status);
  }

  close(socket_child);
  socket_child = -1;

  int ns_fd = -1;
  bool parent_ok = false;
  uint8_t has_succeeded = 0;
  ssize_t received;
  do {
    received = read(socket_parent, &has_succeeded, sizeof(has_succeeded));
  } while (received == -1 && errno == EINTR);

  if (received != (ssize_t)sizeof(has_succeeded) || has_succeeded != 1) {
    LOGE("Namespace setup handshake failed: %s",
         received < 0 ? strerror(errno) :
         (received == 0 ? "child closed handshake socket" : "invalid response"));
    goto parent_cleanup;
  }

  {
    char ns_path[PATH_MAX];
    int path_len = snprintf(ns_path, sizeof(ns_path), "/proc/%d/ns/mnt", fork_pid);
    if (path_len < 0 || (size_t)path_len >= sizeof(ns_path)) {
      LOGE("Mount namespace path is too long");
      goto parent_cleanup;
    }

    ns_fd = open(ns_path, O_RDONLY | O_CLOEXEC);
    if (ns_fd == -1) {
      LOGE("open %s: %s", ns_path, strerror(errno));
      goto parent_cleanup;
    }
  }

  {
    uint8_t opened = 1;
    ssize_t written;
    do {
      written = write(socket_parent, &opened, sizeof(opened));
    } while (written == -1 && errno == EINTR);
    if (written != (ssize_t)sizeof(opened)) {
      LOGE("Failed to acknowledge namespace FD acquisition: %s",
           written < 0 ? strerror(errno) : "short write");
      goto parent_cleanup;
    }
  }

  parent_ok = true;

parent_cleanup:
  if (close(socket_parent) == -1) {
    LOGE("close(namespace handshake socket): %s", strerror(errno));
    parent_ok = false;
  }

  {
    int status = 0;
    pid_t waited;
    do {
      waited = waitpid(fork_pid, &status, 0);
    } while (waited == -1 && errno == EINTR);

    if (waited != fork_pid) {
      LOGE("waitpid(%d): %s", fork_pid, strerror(errno));
      parent_ok = false;
    } else if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
      LOGE("Namespace helper exited abnormally (status=0x%x)", status);
      parent_ok = false;
    }
  }

  if (!parent_ok) {
    if (ns_fd >= 0) close(ns_fd);
    return -1;
  }

  if (mns_state == Clean) clean_namespace_fd = ns_fd;
  else if (mns_state == Mounted) mounted_namespace_fd = ns_fd;

  return ns_fd;
}
