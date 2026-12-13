#include <stdio.h>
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
  if (output == NULL || size == 0) {
    errno = EINVAL;
    return false;
  }

  FILE *current = fopen("/proc/self/attr/current", "r");
  if (current == NULL) {
    LOGE("fopen: %s", strerror(errno));

    return false;
  }

  size_t ret = fread(output, 1, size - 1, current);
  if (ferror(current)) {
    LOGE("fread: %s", strerror(errno));

    fclose(current);

    return false;
  }

  output[ret] = '\0';

  fclose(current);

  return true;
}

void unix_datagram_sendto(const char *restrict path, const void *restrict buf, size_t len) {
  char current_attr[PATH_MAX];
  if (!get_current_attr(current_attr, sizeof(current_attr))) {
    LOGE("Failed to get current attribute");

    return;
  }

  set_socket_create_context(current_attr);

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

  int socket_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (socket_fd == -1) {
    LOGE("socket: %s", strerror(errno));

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
  union {
    struct cmsghdr align;
    char buf[CMSG_SPACE(sizeof(int))];
  } control = { 0 };
  char byte = 0;

  struct iovec iov = {
    .iov_base = &byte,
    .iov_len = sizeof(byte)
  };

  struct msghdr msg = {
    .msg_iov = &iov,
    .msg_iovlen = 1,
    .msg_control = control.buf,
    .msg_controllen = sizeof(control.buf)
  };

  struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
  if (cmsg == NULL) {
    errno = EINVAL;
    return -1;
  }

  cmsg->cmsg_len = CMSG_LEN(sizeof(int));
  cmsg->cmsg_level = SOL_SOCKET;
  cmsg->cmsg_type = SCM_RIGHTS;
  memcpy(CMSG_DATA(cmsg), &sendfd, sizeof(sendfd));

  ssize_t ret;
  do {
    ret = sendmsg(fd, &msg, MSG_NOSIGNAL);
  } while (ret == -1 && errno == EINTR);

  if (ret != (ssize_t)sizeof(byte)) {
    if (ret >= 0) errno = EIO;
    LOGE("sendmsg fd: %s", strerror(errno));
    return -1;
  }

  return ret;
}

int read_fd(int fd) {
  union {
    struct cmsghdr align;
    char buf[CMSG_SPACE(sizeof(int))];
  } control = { 0 };
  char byte = 0;

  struct iovec iov = {
    .iov_base = &byte,
    .iov_len = sizeof(byte)
  };

  struct msghdr msg = {
    .msg_iov = &iov,
    .msg_iovlen = 1,
    .msg_control = control.buf,
    .msg_controllen = sizeof(control.buf)
  };

  ssize_t ret;
  do {
    ret = recvmsg(fd, &msg, MSG_WAITALL | MSG_CMSG_CLOEXEC);
  } while (ret == -1 && errno == EINTR);

  if (ret != (ssize_t)sizeof(byte)) {
    if (ret >= 0) errno = EPROTO;
    LOGE("recvmsg fd payload: %s", strerror(errno));
    return -1;
  }

  int received_fd = -1;
  bool invalid = (msg.msg_flags & MSG_CTRUNC) != 0;

  for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
       cmsg != NULL;
       cmsg = CMSG_NXTHDR(&msg, cmsg)) {
    if (cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS ||
        cmsg->cmsg_len < CMSG_LEN(sizeof(int))) {
      invalid = true;
      continue;
    }

    size_t payload_len = cmsg->cmsg_len - CMSG_LEN(0);
    if (payload_len == 0 || payload_len % sizeof(int) != 0)
      invalid = true;

    size_t count = payload_len / sizeof(int);
    int *fds = (int *)CMSG_DATA(cmsg);
    for (size_t i = 0; i < count; i++) {
      if (received_fd == -1 && !invalid) {
        received_fd = fds[i];
      } else {
        close(fds[i]);
        invalid = true;
      }
    }
  }

  if (invalid || received_fd == -1) {
    if (received_fd != -1) close(received_fd);
    errno = EPROTO;
    LOGE("Invalid SCM_RIGHTS message");
    return -1;
  }

  return received_fd;
}

/*
 * SOCK_STREAM does not preserve write boundaries. Complete short transfers and
 * EINTR here while retaining a short count on EOF for the caller's protocol checks.
 */
static ssize_t write_full(int fd, const void *data, size_t size) {
  const unsigned char *cursor = data;
  size_t done = 0;

  while (done < size) {
    ssize_t n = write(fd, cursor + done, size - done);
    if (n == -1 && errno == EINTR) continue;
    if (n <= 0) return done != 0 ? (ssize_t)done : n;
    done += (size_t)n;
  }

  return (ssize_t)done;
}

static ssize_t read_full(int fd, void *data, size_t size) {
  unsigned char *cursor = data;
  size_t done = 0;

  while (done < size) {
    ssize_t n = read(fd, cursor + done, size - done);
    if (n == -1 && errno == EINTR) continue;
    if (n <= 0) return done != 0 ? (ssize_t)done : n;
    done += (size_t)n;
  }

  return (ssize_t)done;
}

#define write_func(type)                    \
  ssize_t write_## type(int fd, type val) { \
    return write_full(fd, &val, sizeof(type)); \
  }

#define read_func(type)                     \
  ssize_t read_## type(int fd, type *val) { \
    if (val == NULL) { errno = EINVAL; return -1; } \
    return read_full(fd, val, sizeof(type)); \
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
  ssize_t written_bytes = write_full(fd, &str_len, sizeof(str_len));
  if (written_bytes != (ssize_t)sizeof(str_len)) {
    LOGE("Failed to write string length: %zd/%zu bytes.", written_bytes, sizeof(str_len));
    return -1;
  }

  written_bytes = write_full(fd, str, str_len);
  if (written_bytes != (ssize_t)str_len) {
    LOGE("Failed to write string: %zd/%zu bytes.", written_bytes, str_len);
    return -1;
  }

  return written_bytes;
}

ssize_t read_string(int fd, char *restrict buf, size_t buf_size) {
  if (buf == NULL || buf_size == 0) {
    errno = EINVAL;
    return -1;
  }

  size_t str_len = 0;
  ssize_t read_bytes = read_full(fd, &str_len, sizeof(str_len));
  if (read_bytes != (ssize_t)sizeof(str_len)) {
    LOGE("Failed to read string length: %zd/%zu bytes.", read_bytes, sizeof(str_len));
    return -1;
  }

  if (str_len > buf_size - 1) {
    LOGE("Failed to read string: Buffer is too small (%zu > %zu - 1).", str_len, buf_size);
    errno = EMSGSIZE;
    return -1;
  }

  read_bytes = read_full(fd, buf, str_len);
  if (read_bytes != (ssize_t)str_len) {
    LOGE("Failed to read string: %zd/%zu payload bytes.", read_bytes, str_len);
    return -1;
  }

  buf[str_len] = '\0';
  return read_bytes;
}

/* INFO: Cannot use restrict here as execv does not have restrict */
bool exec_command(char *restrict buf, size_t len, const char *restrict file, const char *const argv[]) {
  if (buf == NULL || len == 0 || file == NULL || argv == NULL) {
    errno = EINVAL;
    return false;
  }

  int link[2];
  if (pipe(link) == -1) {
    LOGE("pipe: %s", strerror(errno));
    return false;
  }

  pid_t pid = fork();
  if (pid == -1) {
    LOGE("fork: %s", strerror(errno));
    close(link[0]);
    close(link[1]);
    return false;
  }

  if (pid == 0) {
    close(link[0]);
    if (dup2(link[1], STDOUT_FILENO) == -1) _exit(127);
    close(link[1]);

    /* NOTE: execv requires dropping const from argv. */
    execv(file, (char *const *)argv);
    _exit(127);
  }

  close(link[1]);
  size_t used = 0;
  bool read_ok = true;
  char discard[256];

  for (;;) {
    void *dst = used < len - 1 ? (void *)(buf + used) : (void *)discard;
    size_t capacity = used < len - 1 ? len - 1 - used : sizeof(discard);
    ssize_t n;
    do {
      n = read(link[0], dst, capacity);
    } while (n == -1 && errno == EINTR);

    if (n == 0) break;
    if (n == -1) {
      LOGE("read command output: %s", strerror(errno));
      read_ok = false;
      break;
    }

    if (used < len - 1) used += (size_t)n;
  }

  close(link[0]);
  buf[used] = '\0';

  /* Remove line terminators only; preserve a final non-newline character. */
  while (used > 0 && (buf[used - 1] == '\n' || buf[used - 1] == '\r'))
    buf[--used] = '\0';

  int status = 0;
  pid_t waited;
  do {
    waited = waitpid(pid, &status, 0);
  } while (waited == -1 && errno == EINTR);

  if (waited != pid) {
    LOGE("waitpid: %s", strerror(errno));
    return false;
  }

  if (!read_ok || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    LOGE("command failed: %s (status=%d)", file, status);
    return false;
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
  int ret;
  do {
    ret = poll(&pfd, 1, timeout);
  } while (ret == -1 && errno == EINTR);

  if (ret == -1) {
    LOGE("poll: %s", strerror(errno));
    return false;
  }

  return (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) == 0;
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

    if (!mountinfo_split_line(line, &id, root, sizeof(root),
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
      .source = strdup(source)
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

static bool reap_mount_namespace_child(pid_t pid) {
  int status;
  pid_t waited;
  do {
    waited = waitpid(pid, &status, 0);
  } while (waited == -1 && errno == EINTR);

  if (waited != pid) {
    LOGE("waitpid mount namespace child %d: %s", pid, strerror(errno));
    return false;
  }
  return true;
}

int save_mns_fd(int pid, enum MountNamespaceState mns_state, struct root_impl impl) {
  if (pid <= 0 || (mns_state != Clean && mns_state != Mounted)) {
    errno = EINVAL;
    LOGE("Invalid mount namespace request: pid=%d state=%d", pid, mns_state);
    return -1;
  }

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

    if (switch_mount_namespace(pid) == false) {
      LOGE("Failed to switch mount namespace");

      if (write_uint8_t(socket_child, 0) == -1)
        LOGE("Failed to write to socket_child: %s", strerror(errno));

      goto finalize_mns_fork;
    }

    if (mns_state == Clean) {
      /* Never run unmount operations in the target's shared mount namespace. */
      if (unshare(CLONE_NEWNS) == -1) {
        LOGE("Failed to unshare mount namespace: %s", strerror(errno));

        if (write_uint8_t(socket_child, 0) == -1)
          LOGE("Failed to write to socket_child: %s", strerror(errno));

        goto finalize_mns_fork;
      }

      if (!umount_root(impl)) {
        LOGE("Failed to umount root");

        if (write_uint8_t(socket_child, 0) == -1)
          LOGE("Failed to write to socket_child: %s", strerror(errno));

        goto finalize_mns_fork;
      }
    }

    if (write_uint8_t(socket_child, 1) == -1) {
      LOGE("Failed to write to socket_child: %s", strerror(errno));

      close(socket_child);

      _exit(1);
    }

    uint8_t has_opened = 0;
    if (read_uint8_t(socket_child, &has_opened) == -1)
      LOGE("Failed to read from socket_child: %s", strerror(errno));

    finalize_mns_fork:
      close(socket_child);

      _exit(0);
  }

  close(socket_child);

  uint8_t has_succeeded = 0;
  if (read_uint8_t(socket_parent, &has_succeeded) == -1) {
    LOGE("Failed to read from socket_parent: %s", strerror(errno));

    close(socket_parent);
    reap_mount_namespace_child(fork_pid);

    return -1;
  }

  if (!has_succeeded) {
    LOGE("Failed to umount root");

    close(socket_parent);
    reap_mount_namespace_child(fork_pid);

    return -1;
  }

  char ns_path[PATH_MAX];
  snprintf(ns_path, PATH_MAX, "/proc/%d/ns/mnt", fork_pid);

  int ns_fd = open(ns_path, O_RDONLY | O_CLOEXEC);
  if (ns_fd == -1) {
    LOGE("open: %s", strerror(errno));

    close(socket_parent);
    reap_mount_namespace_child(fork_pid);

    return -1;
  }

  uint8_t opened_signal = 1;
  if (write_uint8_t(socket_parent, opened_signal) == -1) {
    LOGE("Failed to write to socket_parent: %s", strerror(errno));

    close(ns_fd);
    close(socket_parent);
    reap_mount_namespace_child(fork_pid);

    return -1;
  }

  if (close(socket_parent) == -1) {
    LOGE("Failed to close socket_parent: %s", strerror(errno));

    close(ns_fd);
    reap_mount_namespace_child(fork_pid);

    return -1;
  }

  if (!reap_mount_namespace_child(fork_pid)) {
    close(ns_fd);
    return -1;
  }

  if (mns_state == Clean) clean_namespace_fd = ns_fd;
  else if (mns_state == Mounted) mounted_namespace_fd = ns_fd;

  return ns_fd;
}
