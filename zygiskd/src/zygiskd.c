#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <stddef.h>
#include <sys/time.h>
#include <pthread.h>
#include <sys/wait.h>

#include <linux/limits.h>
#include <unistd.h>

#include "constants.h"
#include "root_impl/common.h"
#include "utils.h"

struct Module {
  char *name;
  int lib_fd;
  int companion;
};

struct Context {
  struct Module *modules;
  size_t len;
  pthread_mutex_t companion_lock;
  pthread_cond_t companion_idle;
  size_t active_companion_workers;
};

#define MAX_COMPANION_WORKERS 32u

/* Grow geometrically to avoid one realloc per discovered module. */
static bool reserve_module_slot(struct Context *context, size_t *capacity) {
  if (context->len < *capacity) return true;

  size_t next = *capacity ? *capacity * 2 : 8;
  if (next < *capacity || next > (size_t)-1 / sizeof(struct Module)) {
    errno = ENOMEM;
    return false;
  }

  struct Module *modules = realloc(context->modules, next * sizeof(struct Module));
  if (!modules) return false;

  context->modules = modules;
  *capacity = next;
  return true;
}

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

/* Controller datagrams are packed fixed-width records; pin their wire layout. */
typedef char rzd_msg_header_wire_layout[
  (sizeof(struct rzd_msg_header) == 5 &&
   offsetof(struct rzd_msg_header, data) == 5) ? 1 : -1];
typedef char rzd_info_payload_wire_layout[
  (sizeof(struct rzd_info_payload) == LONGEST_ROOT_IMPL_NAME + sizeof(uint32_t) &&
   offsetof(struct rzd_info_payload, data) == LONGEST_ROOT_IMPL_NAME + sizeof(uint32_t)) ? 1 : -1];

#define PATH_MODULES_DIR "/data/adb/modules"
#define TMP_PATH "/data/adb/rezygisk"
#define CONTROLLER_SOCKET TMP_PATH "/init_monitor"
#define PATH_CP_NAME TMP_PATH "/cp64.sock"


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

/*
 * Resolve module payloads relative to an already-open modules directory.
 * O_NOFOLLOW prevents a module directory, zygisk directory, or payload symlink
 * from redirecting the daemon outside the modules tree.
 */
static int open_module_library(int modules_fd, const char *name, bool check_disabled) {
  int module_fd = openat(modules_fd, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (module_fd == -1) return -1;

  if (check_disabled) {
    struct stat disabled_stat;
    if (fstatat(module_fd, "disable", &disabled_stat, AT_SYMLINK_NOFOLLOW) == 0) {
      close(module_fd);
      errno = ECANCELED;
      return -2;
    }
    if (errno != ENOENT) {
      int saved_errno = errno;
      close(module_fd);
      errno = saved_errno;
      return -1;
    }
  }

  int zygisk_fd = openat(module_fd, "zygisk",
                         O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (zygisk_fd == -1) {
    int saved_errno = errno;
    close(module_fd);
    errno = saved_errno;
    return -1;
  }

  int lib_fd = openat(zygisk_fd, ARCH_STR ".so",
                      O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  int saved_errno = errno;
  close(zygisk_fd);
  close(module_fd);
  if (lib_fd == -1) {
    errno = saved_errno;
    return -1;
  }

  struct stat lib_stat;
  if (fstat(lib_fd, &lib_stat) == -1) {
    saved_errno = errno;
    close(lib_fd);
    errno = saved_errno;
    return -1;
  }
  if (!S_ISREG(lib_stat.st_mode)) {
    close(lib_fd);
    errno = EINVAL;
    return -1;
  }
  return lib_fd;
}

/* WARNING: Dynamic memory based */
static void load_modules(struct Context *restrict context) {
  context->len = 0;
  context->modules = NULL;
  size_t capacity = 0;

  DIR *dir = opendir(PATH_MODULES_DIR);
  if (dir == NULL) {
    LOGE("Failed opening modules directory: %s.", PATH_MODULES_DIR);

    return;
  }

  LOGI("Loading modules for architecture: " ARCH_STR);

  int modules_fd = dirfd(dir);
  struct dirent *entry;
  while ((entry = readdir(dir)) != NULL) {
    if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0 ||
        strcmp(entry->d_name, "rezygisk") == 0) continue;

    struct stat entry_stat;
    if (fstatat(modules_fd, entry->d_name, &entry_stat, AT_SYMLINK_NOFOLLOW) == -1 ||
        !S_ISDIR(entry_stat.st_mode)) continue;

    char *name = entry->d_name;
    int lib_fd = open_module_library(modules_fd, name, true);
    if (lib_fd == -2) continue; /* Disabled module; preserve disable-file semantics. */
    if (lib_fd == -1) {
      if (errno != ENOENT)
        LOGW("Skipping module \"%s\": cannot safely open payload: %s", name, strerror(errno));
      continue;
    }

    if (!reserve_module_slot(context, &capacity)) {
      LOGE("Failed allocating memory for modules.");

      close(lib_fd);

      for (size_t i = 0; i < context->len; i++) {
        free(context->modules[i].name);
        if (context->modules[i].companion >= 0) close(context->modules[i].companion);
        if (context->modules[i].lib_fd >= 0) close(context->modules[i].lib_fd);
      }

      free(context->modules);
      context->modules = NULL;
      context->len = 0;
      capacity = 0;

      closedir(dir);

      return;
    }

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
      capacity = 0;

      closedir(dir);

      return;
    }

    context->modules[context->len].lib_fd = lib_fd;
    context->modules[context->len].companion = -1;
    context->len++;
  }

  /*
   * Load the built-in Treat Wheel plugin last. Its namespace policy must run
   * after third-party module callbacks to retain deterministic precedence.
   */
  int internal_lib_fd = open_module_library(modules_fd, "rezygisk", false);
  if (internal_lib_fd >= 0) {
    if (!reserve_module_slot(context, &capacity)) {
      LOGE("Failed allocating module slot for built-in Treat Wheel");
      close(internal_lib_fd);
    } else {
      char *internal_name = strdup("rezygisk");
      if (internal_name == NULL) {
        LOGE("Failed allocating built-in Treat Wheel module name");
        close(internal_lib_fd);
      } else {
        context->modules[context->len] = (struct Module) {
          .name = internal_name,
          .lib_fd = internal_lib_fd,
          .companion = -1
        };
        context->len++;
        LOGI("Loaded built-in Treat Wheel plugin");
      }
    }
  } else if (errno != ENOENT) {
    LOGW("Skipping built-in Treat Wheel payload: %s", strerror(errno));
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

  return unix_listener_from_path(PATH_CP_NAME);
}

static int spawn_companion(char *argv[], char *name, int lib_fd) {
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

    /* Bound the companion bootstrap handshake; a wedged child must not pin a worker. */
    struct timeval io_timeout = { .tv_sec = 10, .tv_usec = 0 };
    if (setsockopt(daemon_fd, SOL_SOCKET, SO_RCVTIMEO,
                   &io_timeout, sizeof(io_timeout)) == -1 ||
        setsockopt(daemon_fd, SOL_SOCKET, SO_SNDTIMEO,
                   &io_timeout, sizeof(io_timeout)) == -1) {
      LOGE("Failed setting companion handshake timeout: %s", strerror(errno));
      close(daemon_fd);
      return -1;
    }

    int status = 0;
    pid_t waited;
    do {
      waited = waitpid(pid, &status, 0);
    } while (waited == -1 && errno == EINTR);

    if (waited == -1) {
      LOGE("Failed waiting for companion child: %s", strerror(errno));
      close(daemon_fd);
      return -1;
    }

    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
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

static bool remove_module_at(struct Context *context, size_t index) {
  pthread_mutex_lock(&context->companion_lock);
  if (index >= context->len) {
    pthread_mutex_unlock(&context->companion_lock);
    return false;
  }

  struct Module *module = &context->modules[index];
  if (module->companion >= 0) close(module->companion);
  if (module->lib_fd >= 0) close(module->lib_fd);
  free(module->name);

  memmove(&context->modules[index], &context->modules[index + 1],
          (context->len - index - 1) * sizeof(struct Module));
  context->len--;
  pthread_mutex_unlock(&context->companion_lock);
  return true;
}

static bool send_module_dir_fd(struct Context *context, size_t index, int client_fd) {
  pthread_mutex_lock(&context->companion_lock);
  if (index >= context->len) {
    pthread_mutex_unlock(&context->companion_lock);
    write_uint8_t(client_fd, 0);
    return false;
  }

  int modules_fd = open(PATH_MODULES_DIR,
                         O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (modules_fd == -1) {
    pthread_mutex_unlock(&context->companion_lock);
    write_uint8_t(client_fd, 0);
    return false;
  }

  int dir_fd = openat(modules_fd, context->modules[index].name,
                      O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  int saved_errno = errno;
  close(modules_fd);
  if (dir_fd == -1) {
    errno = saved_errno;
    pthread_mutex_unlock(&context->companion_lock);
    write_uint8_t(client_fd, 0);
    return false;
  }

  bool success = write_fd(client_fd, dir_fd) == 1;
  close(dir_fd);
  pthread_mutex_unlock(&context->companion_lock);
  if (!success) write_uint8_t(client_fd, 0);
  return success;
}

struct CompanionRequest {
  struct Context *context;
  char **argv;
  size_t index;
  int client_fd;
};

static void *companion_request_worker(void *opaque) {
  struct CompanionRequest *request = opaque;
  struct Context *context = request->context;
  int client_fd = request->client_fd;

  pthread_mutex_lock(&context->companion_lock);
  if (request->index >= context->len) {
    LOGE("Invalid module index: %zu", request->index);
    write_uint8_t(client_fd, 0);
  } else {
    struct Module *module = &context->modules[request->index];
    if (module->companion >= 0 && !check_unix_socket(module->companion, false)) {
      LOGE("Companion for module \"%s\" crashed", module->name);
      close(module->companion);
      module->companion = -1;
    }

    /* -2 means no companion entry; only -1 is eligible for a retry. */
    if (module->companion == -1) {
      module->companion = spawn_companion(request->argv, module->name, module->lib_fd);
      if (module->companion >= 0) {
        LOGI("Spawned companion for \"%s\": %d", module->name, module->companion);
      } else if (module->companion == -2) {
        LOGI("Module \"%s\" has no companion entry", module->name);
      } else {
        LOGE("Failed to spawn companion for \"%s\": %s", module->name, strerror(errno));
      }
    }

    if (module->companion >= 0) {
      if (write_fd(module->companion, client_fd) == -1) {
        LOGE("Failed forwarding client fd to companion for \"%s\"", module->name);
        write_uint8_t(client_fd, 0);
        close(module->companion);
        module->companion = -1;
      }
    } else {
      write_uint8_t(client_fd, 0);
    }
  }
  pthread_mutex_unlock(&context->companion_lock);

  close(client_fd);
  free(request);

  pthread_mutex_lock(&context->companion_lock);
  if (context->active_companion_workers > 0) context->active_companion_workers--;
  pthread_cond_broadcast(&context->companion_idle);
  pthread_mutex_unlock(&context->companion_lock);
  return NULL;
}

/* WARNING: Dynamic memory based */
void zygiskd_start(char *argv[]) {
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

    unix_datagram_sendto(CONTROLLER_SOCKET, message, sizeof(struct rzd_msg_header) + err_len);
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

    unix_datagram_sendto(CONTROLLER_SOCKET, message, sizeof(struct rzd_msg_header) + info_len);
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

  int sync_error = pthread_mutex_init(&context.companion_lock, NULL);
  if (sync_error != 0) {
    LOGE("Failed to initialize companion mutex: %s", strerror(sync_error));
    close(socket_fd);
    free_modules(&context);
    root_impl_cleanup();
    return;
  }
  sync_error = pthread_cond_init(&context.companion_idle, NULL);
  if (sync_error != 0) {
    LOGE("Failed to initialize companion condition: %s", strerror(sync_error));
    pthread_mutex_destroy(&context.companion_lock);
    close(socket_fd);
    free_modules(&context);
    root_impl_cleanup();
    return;
  }

  bool first_process = true;
  while (1) {
    int client_fd = accept(socket_fd, NULL, NULL);
    if (client_fd == -1) {
      if (errno == EINTR) continue;
      LOGE("accept: %s", strerror(errno));
      break;
    }

    uint8_t action8 = 0;
    ssize_t len = read_uint8_t(client_fd, &action8);
    if (len == -1) {
      LOGE("Failed reading daemon action: %s", strerror(errno));
      close(client_fd);
      continue;
    } else if (len == 0) {
      LOGI("Client disconnected before sending an action");
      close(client_fd);
      continue;
    }

    enum DaemonSocketAction action = (enum DaemonSocketAction)action8;

    switch (action) {
      case ZygoteInjected: {
        struct rzd_msg_header hdr = {
          .cmd = ZYGOTE_INJECTED,
          .len = 0
        };
        unix_datagram_sendto(CONTROLLER_SOCKET, &hdr, sizeof(hdr));

        break;
      }
      case ZygoteRestart: {
        pthread_mutex_lock(&context.companion_lock);
        for (size_t i = 0; i < context.len; i++) {
          if (context.modules[i].companion <= -1) continue;
          close(context.modules[i].companion);
          context.modules[i].companion = -1;
        }
        pthread_mutex_unlock(&context.companion_lock);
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

        struct CompanionRequest *request = malloc(sizeof(*request));
        if (!request) {
          LOGE("Failed allocating companion request");
          write_uint8_t(client_fd, 0);
          break;
        }

        pthread_mutex_lock(&context.companion_lock);
        bool at_capacity = context.active_companion_workers >= MAX_COMPANION_WORKERS;
        if (!at_capacity) context.active_companion_workers++;
        pthread_mutex_unlock(&context.companion_lock);
        if (at_capacity) {
          LOGW("Companion request worker limit reached");
          free(request);
          write_uint8_t(client_fd, 0);
          break;
        }

        *request = (struct CompanionRequest) {
          .context = &context,
          .argv = argv,
          .index = index,
          .client_fd = client_fd
        };
        pthread_t worker;
        int thread_error = pthread_create(&worker, NULL, companion_request_worker, request);
        if (thread_error != 0) {
          LOGE("Failed creating companion request worker: %s", strerror(thread_error));
          free(request);
          pthread_mutex_lock(&context.companion_lock);
          context.active_companion_workers--;
          pthread_cond_broadcast(&context.companion_idle);
          pthread_mutex_unlock(&context.companion_lock);
          write_uint8_t(client_fd, 0);
          break;
        }
        pthread_detach(worker);
        client_fd = -1; /* Worker owns the accepted socket from this point. */
        break;
      }
      case GetModuleDir: {
        size_t index = 0;
        ssize_t ret = read_size_t(client_fd, &index);
        ASSURE_SIZE_READ("GetModuleDir", "index", ret, sizeof(index), break);
        if (!send_module_dir_fd(&context, index, client_fd))
          LOGW("Failed to send module directory fd for index %zu", index);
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

        if ((enum MountNamespaceState)mns_state == Clean)
          save_mns_fd(pid, Mounted, impl);

        int ns_fd = save_mns_fd(pid, (enum MountNamespaceState)mns_state, impl);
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

        uint8_t removed = remove_module_at(&context, index) ? 1 : 0;
        ret = write_uint8_t(client_fd, removed);
        ASSURE_SIZE_WRITE("RemoveModule", "response", ret, sizeof(removed), break);
        break;
      }
    }

    if (client_fd >= 0) close(client_fd);
  }

  close(socket_fd);
  pthread_mutex_lock(&context.companion_lock);
  while (context.active_companion_workers != 0)
    pthread_cond_wait(&context.companion_idle, &context.companion_lock);
  pthread_mutex_unlock(&context.companion_lock);
  pthread_cond_destroy(&context.companion_idle);
  pthread_mutex_destroy(&context.companion_lock);
  free_modules(&context);
  root_impl_cleanup();
}
