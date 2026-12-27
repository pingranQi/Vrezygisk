#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>

#include <linux/limits.h>
#include <unistd.h>

#include "constants.h"
#include "nsdaemon.h"
#include "root_impl/common.h"
#include "utils.h"
#include "../../loader/src/include/ipc_names.h"

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif
#ifndef MFD_ALLOW_SEALING
#define MFD_ALLOW_SEALING 0x0002U
#endif
#ifndef F_ADD_SEALS
#define F_ADD_SEALS 1033
#endif
#ifndef F_SEAL_SEAL
#define F_SEAL_SEAL 0x0001
#define F_SEAL_SHRINK 0x0002
#define F_SEAL_GROW 0x0004
#define F_SEAL_WRITE 0x0008
#endif

struct Module {
  char *name;
  int lib_fd;
  int companion;
  bool removed;
  bool quarantined;
};

struct Context {
  struct Module *modules;
  size_t len;
};

struct rzd_msg_header {
  uint8_t cmd;
  uint32_t len;
  char data[0];
} __attribute__((packed));

struct rzd_info_payload {
  char impl[LONGEST_ROOT_IMPL_NAME];
  uint32_t modules_count;
  char data[0];
} __attribute__((packed));

#define PATH_MODULES_DIR "/data/adb/modules"
#define TMP_PATH RZ_RUNTIME_DIR
#define CONTROLLER_SOCKET TMP_PATH "/init_monitor"
#define PATH_CP_NAME TMP_PATH "/cp64.sock"
#define RZ_CP_TOKEN_FILE ".ipc_cp"
#define RZ_MON_TOKEN_FILE ".ipc_mon"

static pid_t g_nsdaemon_pid = -1;
static int g_nsdaemon_fd = -1;

static bool copy_fd_contents(int src_fd, int dst_fd, off_t total_size) {
  off_t offset = 0;
  while (offset < total_size) {
    ssize_t sent = sendfile(dst_fd, src_fd, &offset, (size_t)(total_size - offset));
    if (sent > 0) continue;
    if (sent == -1 && errno == EINTR) continue;
    break;
  }
  if (offset == total_size) return true;

  if (lseek(src_fd, offset, SEEK_SET) == -1 ||
      lseek(dst_fd, offset, SEEK_SET) == -1)
    return false;

  uint8_t buf[16384];
  while (offset < total_size) {
    size_t want = sizeof(buf);
    if ((off_t)want > total_size - offset) want = (size_t)(total_size - offset);
    ssize_t r = read(src_fd, buf, want);
    if (r <= 0) {
      if (r == -1 && errno == EINTR) continue;
      return false;
    }
    size_t written = 0;
    while (written < (size_t)r) {
      ssize_t w = write(dst_fd, buf + written, (size_t)r - written);
      if (w <= 0) {
        if (w == -1 && errno == EINTR) continue;
        return false;
      }
      written += (size_t)w;
    }
    offset += r;
  }
  return true;
}

static int stage_module_memfd(const char *so_path) {
  int src_fd = open(so_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (src_fd == -1) return -1;

  struct stat st;
  if (fstat(src_fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
    close(src_fd);
    return -1;
  }

#ifdef __NR_memfd_create
  int mfd = (int)syscall(__NR_memfd_create, "jit-cache", MFD_CLOEXEC | MFD_ALLOW_SEALING);
  if (mfd == -1 && errno == EINVAL)
    mfd = (int)syscall(__NR_memfd_create, "jit-cache", MFD_CLOEXEC);
  if (mfd >= 0) {
    if (ftruncate(mfd, st.st_size) == 0 && copy_fd_contents(src_fd, mfd, st.st_size)) {
      int seals = F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE;
      (void)fcntl(mfd, F_ADD_SEALS, seals);
      (void)lseek(mfd, 0, SEEK_SET);
      close(src_fd);
      return mfd;
    }
    close(mfd);
  }
#endif
  /* Fallback for kernels without memfd_create (< 3.17). */
  return src_fd;
}

static void send_monitor_msg(const void *buf, size_t len) {
  char token[65] = { 0 };
  if (rz_ipc_read_token(TMP_PATH, RZ_MON_TOKEN_FILE, token, sizeof(token))) {
    struct sockaddr_un addr;
    socklen_t alen = rz_ipc_fill_abstract_addr(&addr, token);
    if (alen > 0) {
      int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
      if (fd >= 0) {
        (void)sendto(fd, buf, len, 0, (struct sockaddr *)&addr, alen);
        close(fd);
        return;
      }
    }
  }
  unix_datagram_sendto(CONTROLLER_SOCKET, buf, len);
}
#define ZYGISKD_FILE PATH_MODULES_DIR "/rezygisk/bin/zygiskd64"
#define ZYGISKD_PATH "/data/adb/modules/rezygisk/bin/zygiskd64"

#ifdef __aarch64__
  #define ARCH_STR "arm64-v8a"
#elif __arm__
  #define ARCH_STR "armeabi-v7a"
#elif __x86_64__
  #define ARCH_STR "x86_64"
#elif __i386__
  #define ARCH_STR "x86"
#else
  #error "Unsupported architecture"
  #define ARCH_STR "unknown"
#endif

/* WARNING: Dynamic memory based */
static void load_modules(struct Context *restrict context) {
  context->len = 0;
  context->modules = NULL;

  DIR *dir = opendir(PATH_MODULES_DIR);
  if (dir == NULL) {
    LOGE("Failed opening modules directory: %s.", PATH_MODULES_DIR);

    return;
  }

  LOGI("Loading modules for architecture: " ARCH_STR);

  struct dirent *entry;
  while ((entry = readdir(dir)) != NULL) {
    if (entry->d_type != DT_DIR) continue; /* INFO: Only directories */
    if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0 || strcmp(entry->d_name, "rezygisk") == 0) continue;

    char *name = entry->d_name;
    char so_path[PATH_MAX];
    snprintf(so_path, PATH_MAX, "/data/adb/modules/%s/zygisk/" ARCH_STR ".so", name);

    if (access(so_path, R_OK) == -1) continue;

    char disabled[PATH_MAX];
    snprintf(disabled, PATH_MAX, "/data/adb/modules/%s/disable", name);

    if (access(disabled, F_OK) == 0) continue;

    int lib_fd = stage_module_memfd(so_path);
    if (lib_fd == -1) {
      LOGE("Failed loading module \"%s\"", name);

      continue;
    }

    struct Module *tmp_modules = realloc(context->modules, (context->len + 1) * sizeof(struct Module));
    if (tmp_modules == NULL) {
      LOGE("Failed reallocating memory for modules.");

      close(lib_fd);

      for (size_t i = 0; i < context->len; i++) {
        free(context->modules[i].name);
        if (context->modules[i].companion >= 0) close(context->modules[i].companion);
        if (context->modules[i].lib_fd >= 0) close(context->modules[i].lib_fd);
      }

      free(context->modules);
      context->modules = NULL;
      context->len = 0;

      closedir(dir);

      return;
    }
    context->modules = tmp_modules;

    context->modules[context->len].name = strdup(name);
    if (context->modules[context->len].name == NULL) {
      LOGE("Failed to strdup for the module \"%s\": %s", name, strerror(errno));

      close(lib_fd);

      for (size_t i = 0; i < context->len; i++) {
        free(context->modules[i].name);
        if (context->modules[i].companion >= 0) close(context->modules[i].companion);
        if (context->modules[i].lib_fd >= 0) close(context->modules[i].lib_fd);
      }

      free(context->modules);
      context->modules = NULL;
      context->len = 0;

      closedir(dir);

      return;
    }

    context->modules[context->len].lib_fd = lib_fd;
    context->modules[context->len].companion = -1;
    context->modules[context->len].removed = false;
    context->modules[context->len].quarantined = false;
    context->len++;
  }

  closedir(dir);
}

static void free_modules(struct Context *restrict context) {
  for (size_t i = 0; i < context->len; i++) {
    free(context->modules[i].name);
    if (context->modules[i].companion >= 0) close(context->modules[i].companion);
    if (context->modules[i].lib_fd >= 0) close(context->modules[i].lib_fd);
  }

  free(context->modules);
}

static int create_daemon_socket(void) {
  set_socket_create_context("u:r:zygote:s0");

  char token[RZ_IPC_TOKEN_LEN + 1];
  if (rz_ipc_random_hex(token) &&
      rz_ipc_write_token(TMP_PATH, RZ_CP_TOKEN_FILE, token)) {
    struct sockaddr_un addr;
    socklen_t alen = rz_ipc_fill_abstract_addr(&addr, token);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd >= 0 && alen > 0 &&
        bind(fd, (struct sockaddr *)&addr, alen) == 0 &&
        listen(fd, 8) == 0) {
      LOGI("Bound randomized abstract daemon socket");
      return fd;
    }
    if (fd >= 0) close(fd);
  }

  return unix_listener_from_path(PATH_CP_NAME);
}

static int spawn_companion(char *restrict argv[], char *restrict name, int lib_fd) {
  int sockets[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == -1) {
    LOGE("Failed creating socket pair.");

    return -1;
  }

  int daemon_fd = sockets[0];
  int companion_fd = sockets[1];

  pid_t pid = fork();
  if (pid < 0) {
    LOGE("Failed forking companion: %s", strerror(errno));

    close(companion_fd);
    close(daemon_fd);

    return -1;
  }

  if (pid > 0) {
    close(companion_fd);

    int status = 0;
    pid_t waited;
    do {
      waited = waitpid(pid, &status, 0);
    } while (waited == -1 && errno == EINTR);

    if (waited != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
      LOGE("Exited with status %d", status);

      close(daemon_fd);

      return -1;
    }

    if (write_string(daemon_fd, name) == -1) {
      LOGE("Failed writing module name.");

      close(daemon_fd);

      return -1;
    }

    if (write_fd(daemon_fd, lib_fd) == -1) {
      LOGE("Failed sending library fd.");

      close(daemon_fd);

      return -1;
    }

    uint8_t response = 0;
    ssize_t ret = read_uint8_t(daemon_fd, &response);
    if (ret <= 0) {
      LOGE("Failed reading companion response.");

      close(daemon_fd);

      return -1;
    }

    switch (response) {
      /* INFO: Even without any entry, we should still just deal with it */
      case 0: {
        close(daemon_fd);

        return -2;
      }
      case 1: { return daemon_fd; }
      /* TODO: Should we be closing daemon socket here? (in non-0-and-1 case) */
      default: {
        close(daemon_fd);

        return -1;
      }
    }
  /* INFO: if pid == 0: */
  }

  close(daemon_fd);

  /* INFO: There is no case where this will fail with a valid fd. */
  /* INFO: Remove FD_CLOEXEC flag to avoid closing upon exec */
  if (fcntl(companion_fd, F_SETFD, 0) == -1) {
    LOGE("Failed removing FD_CLOEXEC flag: %s", strerror(errno));

    close(companion_fd);

    exit(1);
  }

  char *process = argv[0];
  char nice_name[256];
  char *last = strrchr(process, '/');
  if (last == NULL) {
    snprintf(nice_name, sizeof(nice_name), "%s", process);
  } else {
    snprintf(nice_name, sizeof(nice_name), "%s", last + 1);
  }

  char process_name[256];
  snprintf(process_name, sizeof(process_name), "%s-%s", nice_name, name);

  char companion_fd_str[32];
  snprintf(companion_fd_str, sizeof(companion_fd_str), "%d", companion_fd);

  char companion[] = "companion";
  char *eargv[] = { process_name, companion, companion_fd_str, NULL };
  if (non_blocking_execv(ZYGISKD_PATH, eargv) == -1) {
    LOGE("Failed executing companion: %s", strerror(errno));

    close(companion_fd);

    exit(1);
  }

  exit(0);
}

/* WARNING: Dynamic memory based */
void zygiskd_start(char *restrict argv[]) {
  /* INFO: When implementation is None or Multiple, it won't set the values
            for the context, causing it to have garbage values. In response
            to that, "= { 0 }" is used to ensure that the values are clean. */
  struct Context context = { 0 };

  struct root_impl impl;
  get_impl(&impl);
  if (impl.impl == None || impl.impl == Multiple) {
    const char *msg = NULL;
    if (impl.impl == None) msg = "Unsupported environment: Unknown root implementation";
    else msg = "Unsupported environment: Multiple root implementations found";

    LOGE("%s", msg);

    size_t err_len = strlen(msg) + 1;

    struct rzd_msg_header *message = malloc(sizeof(struct rzd_msg_header) + err_len);
    if (message == NULL) {
      LOGE("Failed allocating error info message: %s", strerror(errno));

      exit(EXIT_FAILURE);
    }

    message->cmd = DAEMON_SET_ERROR_INFO;
    message->len = (uint32_t)err_len;
    memcpy(message->data, msg, err_len);

    send_monitor_msg(message, sizeof(struct rzd_msg_header) + err_len);
    free(message);

    exit(EXIT_FAILURE);
  } else {
    load_modules(&context);

    size_t info_len = sizeof(struct rzd_info_payload);
    for (size_t i = 0; i < context.len; i++) {
      info_len += strlen(context.modules[i].name) + 1;
    }

    struct rzd_msg_header *message = malloc(sizeof(struct rzd_msg_header) + info_len);
    if (message == NULL) {
      LOGE("Failed allocating info message: %s", strerror(errno));

      free_modules(&context);
      root_impl_cleanup();

      return;
    }

    message->cmd = DAEMON_SET_INFO;
    message->len = (uint32_t)info_len;

    struct rzd_info_payload *info = (void *)message->data;
    stringify_root_impl_name(impl, info->impl);
    info->modules_count = (uint32_t)context.len;

    char *raw_payload = info->data;
    for (size_t i = 0; i < context.len; i++) {
      size_t module_name_len = strlen(context.modules[i].name);
      memcpy(raw_payload, context.modules[i].name, module_name_len + 1);
      raw_payload += module_name_len + 1;
    }

    send_monitor_msg(message, sizeof(struct rzd_msg_header) + info_len);
    free(message);

    LOGI("Sent root implementation and modules information to controller socket");
  }

  int socket_fd = create_daemon_socket();
  if (socket_fd == -1) {
    LOGE("Failed creating daemon socket");

    free_modules(&context);

    root_impl_cleanup();

    return;
  }

  struct sigaction sa = { .sa_handler = SIG_IGN };
  sigaction(SIGPIPE, &sa, NULL);

  bool first_process = true;
  while (1) {
    int client_fd = accept(socket_fd, NULL, NULL);
    if (client_fd == -1) {
      LOGE("accept: %s", strerror(errno));

      break;
    }

    uint8_t action8 = 0;
    ssize_t len = read_uint8_t(client_fd, &action8);
    if (len == -1) {
      LOGE("read: %s", strerror(errno));

      close(client_fd);

      break;
    } else if (len == 0) {
      LOGI("Client disconnected");

      close(client_fd);

      break;
    }

    enum DaemonSocketAction action = (enum DaemonSocketAction)action8;

    switch (action) {
      case ZygoteInjected: {
        struct rzd_msg_header hdr = {
          .cmd = ZYGOTE_INJECTED,
          .len = 0
        };
        send_monitor_msg(&hdr, sizeof(hdr));

        break;
      }
      case ZygoteRestart: {
        for (size_t i = 0; i < context.len; i++) {
          if (context.modules[i].companion <= -1) continue;

          close(context.modules[i].companion);
          context.modules[i].companion = -1;
        }

        break;
      }
      case GetProcessFlags: {
        uint32_t uid = 0;
        ssize_t ret = read_uint32_t(client_fd, &uid);
        ASSURE_SIZE_READ("GetProcessFlags", "uid", ret, sizeof(uid), break);

        /* INFO: Only used for Magisk, as it saves process names and not UIDs. */
        char process[PROCESS_NAME_MAX_LEN];
        ret = read_string(client_fd, process, sizeof(process));
        if (ret == -1) {
          LOGE("Failed reading process name.");

          break;
        }

        uint32_t flags = 0;
        if (first_process) {
          flags |= PROCESS_IS_FIRST_STARTED;

          first_process = false;
        }

        enum uid_manager_state manager = uid_is_manager(uid);
        if (manager == UID_MANAGER_YES) {
          flags |= PROCESS_IS_MANAGER;
        } else if (manager == UID_MANAGER_NO) {
          if (uid_granted_root(uid)) {
            flags |= PROCESS_GRANTED_ROOT;
          }
          if (uid_should_umount(uid, (const char *const)process)) {
            flags |= PROCESS_ON_DENYLIST;
          }
        } else {
          /* UNKNOWN must not fall into denylist evaluation or namespace revert. */
          LOGW("Could not classify uid %u as manager; leaving it unclassified.", uid);
        }

        switch (impl.impl) {
          case None: { break; }
          case Multiple: { break; }
          case KernelSU: {
            flags |= PROCESS_ROOT_IS_KSU;

            break;
          }
          case APatch: {
            flags |= PROCESS_ROOT_IS_APATCH;

            break;
          }
          case Magisk: {
            flags |= PROCESS_ROOT_IS_MAGISK;

            break;
          }
        }

        ret = write_uint32_t(client_fd, flags);
        ASSURE_SIZE_WRITE("GetProcessFlags", "flags", ret, sizeof(flags), break);

        break;
      }
      case GetInfo: {
        uint32_t flags = 0;

        switch (impl.impl) {
          case None: { break; }
          case Multiple: { break; }
          case KernelSU: {
            flags |= PROCESS_ROOT_IS_KSU;

            break;
          }
          case APatch: {
            flags |= PROCESS_ROOT_IS_APATCH;

            break;
          }
          case Magisk: {
            flags |= PROCESS_ROOT_IS_MAGISK;

            break;
          }
        }

        ssize_t ret = write_uint32_t(client_fd, flags);
        ASSURE_SIZE_WRITE("GetInfo", "flags", ret, sizeof(flags), break);

        /* TODO: Use pid_t */
        uint32_t pid = (uint32_t)getpid();
        ret = write_uint32_t(client_fd, pid);
        ASSURE_SIZE_WRITE("GetInfo", "pid", ret, sizeof(pid), break);

        size_t modules_len = context.len;
        ret = write_size_t(client_fd, modules_len);
        ASSURE_SIZE_WRITE("GetInfo", "modules_len", ret, sizeof(modules_len), break);

        for (size_t i = 0; i < modules_len; i++) {
          ret = write_string(client_fd, context.modules[i].name);
          if (ret == -1) {
            LOGE("Failed writing module name.");

            break;
          }
        }

        break;
      }
      case ReadModules: {
        size_t clen = context.len;
        ssize_t ret = write_size_t(client_fd, clen);
        ASSURE_SIZE_WRITE("ReadModules", "len", ret, sizeof(clen), break);

        for (size_t i = 0; i < clen; i++) {
          char lib_path[PATH_MAX];
          snprintf(lib_path, PATH_MAX, "/data/adb/modules/%s/zygisk/" ARCH_STR ".so", context.modules[i].name);

          if (write_string(client_fd, lib_path) == -1) {
            LOGE("Failed writing module path.");

            break;
          }
        }

        break;
      }
      case RequestCompanionSocket: {
        size_t index = 0;
        ssize_t ret = read_size_t(client_fd, &index);
        ASSURE_SIZE_READ("RequestCompanionSocket", "index", ret, sizeof(index), break);

        if (index >= context.len) {
          LOGE("Invalid module index: %zu", index);

          ret = write_uint8_t(client_fd, 0);
          ASSURE_SIZE_WRITE("RequestCompanionSocket", "response", ret, sizeof(uint8_t), break);

          break;
        }

        struct Module *module = &context.modules[index];
        if (module->removed || module->quarantined || module->name == NULL) {
          ret = write_uint8_t(client_fd, 0);
          ASSURE_SIZE_WRITE("RequestCompanionSocket", "response", ret, sizeof(uint8_t), break);
          break;
        }
        if (module->companion >= 0) {
          if (!check_unix_socket(module->companion, false)) {
            LOGE(" - Companion for module \"%s\" crashed", module->name);

            close(module->companion);
            module->companion = -1;
          }
        }

        if (module->companion <= -1) {
          module->companion = spawn_companion(argv, module->name, module->lib_fd);

          if (module->companion >= 0) {
            LOGI(" - Spawned companion for \"%s\": %d", module->name, module->companion);
          } else if (module->companion == -2) {
            LOGE(" - No companion spawned for \"%s\" because it has no entry.", module->name);
          } else {
            LOGE(" - Failed to spawn companion for \"%s\": %s", module->name, strerror(errno));
          }
        }

        /*
          INFO: Companion already exists or was created. In any way,
                 it should be in the while loop to receive fds now,
                 so just sending the file descriptor of the client is
                 safe.
        */
        if (module->companion >= 0) {
          LOGI(" - Sending companion fd socket of module \"%s\"", module->name);

          if (write_fd(module->companion, client_fd) != 1) {
            LOGE(" - Failed to send companion fd socket of module \"%s\"", module->name);

            ret = write_uint8_t(client_fd, 0);
            ASSURE_SIZE_WRITE("RequestCompanionSocket", "response", ret, sizeof(uint8_t), break);

            close(module->companion);
            module->companion = -1;
          }
        } else {
          LOGE(" - Failed to spawn companion for module \"%s\"", module->name);

          ret = write_uint8_t(client_fd, 0);
          ASSURE_SIZE_WRITE("RequestCompanionSocket", "response", ret, sizeof(uint8_t), break);
        }

        break;
      }
      case GetModuleDir: {
        size_t index = 0;
        ssize_t ret = read_size_t(client_fd, &index);
        ASSURE_SIZE_READ("GetModuleDir", "index", ret, sizeof(index), break);

        if (index >= context.len) {
          LOGE("Invalid module index: %zu", index);

          ret = write_uint8_t(client_fd, 0);
          ASSURE_SIZE_WRITE("GetModuleDir", "response", ret, sizeof(uint8_t), break);

          break;
        }

        if (context.modules[index].removed || context.modules[index].name == NULL) {
          ret = write_uint8_t(client_fd, 0);
          ASSURE_SIZE_WRITE("GetModuleDir", "response", ret, sizeof(uint8_t), break);
          break;
        }

        char module_dir[PATH_MAX];
        snprintf(module_dir, PATH_MAX, "%s/%s", PATH_MODULES_DIR, context.modules[index].name);

        int fd = open(module_dir, O_RDONLY);
        if (fd == -1) {
          LOGE("Failed opening module directory \"%s\": %s", module_dir, strerror(errno));

          break;
        }

        if (write_fd(client_fd, fd) == -1) {
          LOGE("Failed sending module directory \"%s\" fd: %s", module_dir, strerror(errno));

          close(fd);

          break;
        }

        close(fd);

        break;
      }
      case UpdateMountNamespace: {
        pid_t pid = 0;
        ssize_t ret = read_uint32_t(client_fd, (uint32_t *)&pid);
        ASSURE_SIZE_READ("UpdateMountNamespace", "pid", ret, sizeof(pid), break);

        uint8_t mns_state = 0;
        ret = read_uint8_t(client_fd, &mns_state);
        ASSURE_SIZE_READ("UpdateMountNamespace", "mns_state", ret, sizeof(mns_state), break);

        uint32_t our_pid = (uint32_t)getpid();
        ret = write_uint32_t(client_fd, our_pid);
        ASSURE_SIZE_WRITE("UpdateMountNamespace", "our_pid", ret, sizeof(our_pid), break);

        int ns_fd = -1;
        if ((enum MountNamespaceState)mns_state == Clean) {
          save_mns_fd(pid, Mounted, impl);
          if (g_nsdaemon_pid > 0 && g_nsdaemon_fd >= 0 &&
              kill(g_nsdaemon_pid, 0) == 0) {
            ns_fd = g_nsdaemon_fd;
          } else {
            nsdaemon_stop(&g_nsdaemon_pid, &g_nsdaemon_fd);
            g_nsdaemon_pid = nsdaemon_start(pid, impl, &g_nsdaemon_fd);
            ns_fd = g_nsdaemon_fd;
          }
        }
        if (ns_fd == -1)
          ns_fd = save_mns_fd(pid, (enum MountNamespaceState)mns_state, impl);
        if (ns_fd == -1) {
          LOGE("Failed to save mount namespace fd for pid %d: %s", pid, strerror(errno));

          ret = write_uint32_t(client_fd, (uint32_t)0);
          ASSURE_SIZE_WRITE("UpdateMountNamespace", "ns_fd", ret, sizeof(ns_fd), break);

          break;
        }

        ret = write_uint32_t(client_fd, (uint32_t)ns_fd);
        ASSURE_SIZE_WRITE("UpdateMountNamespace", "ns_fd", ret, sizeof(ns_fd), break);

        break;
      }
      case RemoveModule: {
        size_t index = 0;
        ssize_t ret = read_size_t(client_fd, &index);
        ASSURE_SIZE_READ("RemoveModule", "index", ret, sizeof(index), break);

        if (index >= context.len) {
          LOGE("Invalid module index: %zu", index);

          ret = write_uint8_t(client_fd, 0);
          ASSURE_SIZE_WRITE("RemoveModule", "response", ret, sizeof(uint8_t), break);

          break;
        }

        struct Module *module = &context.modules[index];
        if (module->companion >= 0) {
          close(module->companion);
          module->companion = -1;
        }

        free(module->name);
        module->name = NULL;

        if (module->lib_fd >= 0) {
          close(module->lib_fd);
          module->lib_fd = -1;
        }

        /* Keep indices stable for already-forked Zygote instances (VexZygisk pattern). */
        module->removed = true;
        module->quarantined = true;

        ret = write_uint8_t(client_fd, 1);
        ASSURE_SIZE_WRITE("RemoveModule", "response", ret, sizeof(uint8_t), break);

        break;
      }
    }

    close(client_fd);
  }

  nsdaemon_stop(&g_nsdaemon_pid, &g_nsdaemon_fd);
  close(socket_fd);
  free_modules(&context);
  root_impl_cleanup();
}
