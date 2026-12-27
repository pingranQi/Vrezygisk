#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>

#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <linux/un.h>
#include <sys/socket.h>

#include "logging.h"
#include "misc.h"
#include "socket_utils.h"

#include "daemon.h"

#define SOCKET_FILE_NAME "cp64.sock"
#define REZYGISKD_MODULES_MAX 4096u

/* Module IDs are directory names, never arbitrary relative paths. */
static bool valid_module_id(const char *name) {
  if (!name || !*name || strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
    return false;

  size_t len = strnlen(name, NAME_MAX + 1u);
  if (len == 0 || len > NAME_MAX) return false;

  for (size_t i = 0; i < len; i++) {
    unsigned char ch = (unsigned char)name[i];
    if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
          (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.'))
      return false;
  }
  return true;
}

static int rezygiskd_connect(uint8_t retry) {
  struct sockaddr_un addr = {
    .sun_family = AF_UNIX,
    .sun_path = { 0 }
  };
  _Static_assert(sizeof(TMP_PATH "/" SOCKET_FILE_NAME) <= sizeof(addr.sun_path),
                 "daemon socket path does not fit sockaddr_un.sun_path");
  int path_len = snprintf(addr.sun_path, sizeof(addr.sun_path),
                          "%s/%s", TMP_PATH, SOCKET_FILE_NAME);
  if (path_len < 0 || (size_t)path_len >= sizeof(addr.sun_path)) {
    LOGE("Daemon socket path does not fit sockaddr_un.sun_path");
    return -1;
  }

  retry++;
  while (--retry) {
    int fd = socket(PF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd == -1) {
      PLOGE("socket");

      return -1;
    }

    int ret = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    if (ret == -1) {
      PLOGE("connect (retry: %d)", retry);

      close(fd);

      if (retry == 1) return -1;

      sleep(1);

      /* INFO: Try again with a new socket; fd is closed here. */
      continue;
    }

    return fd;
  }

  return -1;
}

/* TODO: We should unify all of those */
#define safe_write(fn, name, ret_type)             \
  if (fn == -1) {                                  \
    LOGE("Failed to write " name " to ReZygiskd"); \
                                                   \
    close(fd);                                     \
                                                   \
    ret_type;                                      \
  }

#define safe_read(fn, name, ret_type)               \
  if (fn == -1) {                                   \
    LOGE("Failed to read " name " from ReZygiskd"); \
                                                    \
    close(fd);                                      \
                                                    \
    ret_type;                                       \
  }

bool rezygiskd_zygote_injected() {
  int fd = rezygiskd_connect(5);
  if (fd == -1) return false;

  safe_write(write_uint8_t(fd, (uint8_t)ZygoteInjected), "ZygoteInjected action", return false);

  close(fd);

  return true;
}

uint32_t rezygiskd_get_process_flags(uid_t uid, const char *const process) {
  int fd = rezygiskd_connect(1);
  if (fd == -1) return 0;

  safe_write(write_uint8_t(fd, (uint8_t)GetProcessFlags), "GetProcessFlags action", return 0);
  safe_write(write_uint32_t(fd, (uint32_t)uid), "uid", return 0);
  safe_write(write_string(fd, process), "process name", return 0);

  uint32_t res = 0;
  safe_read(read_uint32_t(fd, &res), "process flags", return 0);

  close(fd);

  return res;
}

void rezygiskd_get_info(struct rezygisk_info *info) {
  int fd = rezygiskd_connect(1);
  if (fd == -1) {
    info->running = false;

    return;
  }

  info->running = true;

  safe_write(write_uint8_t(fd, (uint8_t)GetInfo), "GetInfo action", return);

  uint32_t flags = 0;
  safe_read(read_uint32_t(fd, &flags), "info flags", return);

  if (flags & (1 << 28)) info->root_impl = ROOT_IMPL_APATCH;
  else if (flags & (1 << 29)) info->root_impl = ROOT_IMPL_KERNELSU;
  else if (flags & (1 << 30)) info->root_impl = ROOT_IMPL_MAGISK;
  else info->root_impl = ROOT_IMPL_NONE;

  safe_read(read_uint32_t(fd, (uint32_t *)&info->pid), "pid", return);

  safe_read(read_size_t(fd, &info->modules.modules_count), "modules count", return);
  if (info->modules.modules_count > REZYGISKD_MODULES_MAX) {
    LOGE("Daemon module count %zu exceeds the limit %u",
         info->modules.modules_count, REZYGISKD_MODULES_MAX);
    info->modules.modules_count = 0;
    info->modules.modules = NULL;
    close(fd);
    return;
  }
  if (info->modules.modules_count == 0) {
    info->modules.modules = NULL;

    close(fd);

    return;
  }

  info->modules.modules = (char **)malloc(sizeof(char *) * info->modules.modules_count);
  if (!info->modules.modules) {
    PLOGE("allocating modules name memory");

    info->modules.modules_count = 0;

    close(fd);

    return;
  }

  for (size_t i = 0; i < info->modules.modules_count; i++) {
    char *module_name = read_string(fd);
    if (module_name == NULL) {
      PLOGE("reading module name");

      goto info_cleanup;
    }

    if (!valid_module_id(module_name)) {
      LOGE("Rejecting invalid module ID received from daemon");
      free(module_name);
      goto info_cleanup;
    }

    /* Open each path component relative to a trusted directory FD. */
    int modules_fd = open("/data/adb/modules",
                           O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (modules_fd == -1) {
      PLOGE("open /data/adb/modules");
      free(module_name);
      goto info_cleanup;
    }

    int module_dir_fd = openat(modules_fd, module_name,
                               O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    close(modules_fd);
    if (module_dir_fd == -1) {
      PLOGE("open module directory for validated module ID");
      free(module_name);
      goto info_cleanup;
    }

    int prop_fd = openat(module_dir_fd, "module.prop",
                         O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    close(module_dir_fd);
    if (prop_fd == -1) {
      PLOGE("open module.prop for validated module ID");
      free(module_name);
      goto info_cleanup;
    }

    struct stat prop_stat;
    if (fstat(prop_fd, &prop_stat) == -1 || !S_ISREG(prop_stat.st_mode)) {
      LOGE("module.prop is not a regular file");
      close(prop_fd);
      free(module_name);
      goto info_cleanup;
    }

    FILE *module_prop = fdopen(prop_fd, "r");
    if (!module_prop) {
      PLOGE("fdopen module.prop");
      close(prop_fd);
      free(module_name);
      goto info_cleanup;
    }

    info->modules.modules[i] = NULL;

    char line[1024];
    while (fgets(line, sizeof(line), module_prop) != NULL) {
      if (strncmp(line, "name=", strlen("name=")) != 0) continue;

      size_t name_len = strlen(line + strlen("name="));
      if (name_len == 0 || line[name_len + strlen("name=") - 1] != '\n') {
        LOGE("Invalid module name metadata");
        fclose(module_prop);
        free(module_name);
        goto info_cleanup;
      }

      info->modules.modules[i] = strndup(line + strlen("name="), name_len - 1);
      if (info->modules.modules[i] == NULL) {
        PLOGE("allocate memory for module name metadata");
        fclose(module_prop);
        free(module_name);
        goto info_cleanup;
      }
      break;
    }

    if (info->modules.modules[i] == NULL) {
      PLOGE("failed to read module name metadata");
      fclose(module_prop);
      free(module_name);
      goto info_cleanup;
    }

    fclose(module_prop);
    free(module_name);

    continue;

    info_cleanup:
      info->modules.modules_count = i;
      free_rezygisk_info(info);

      break;
  }

  close(fd);
}

void free_rezygisk_info(struct rezygisk_info *info) {
  for (size_t i = 0; i < info->modules.modules_count; i++) {
    free(info->modules.modules[i]);
  }

  free(info->modules.modules);
  info->modules.modules = NULL;
  info->modules.modules_count = 0;
}

bool rezygiskd_read_modules(struct zygisk_modules *modules) {
  modules->modules = NULL;
  modules->modules_count = 0;

  int fd = rezygiskd_connect(1);
  if (fd == -1) return false;

  safe_write(write_uint8_t(fd, (uint8_t)ReadModules), "ReadModules action", return false);

  size_t len = 0;
  safe_read(read_size_t(fd, &len), "modules count", return false);
  if (len > REZYGISKD_MODULES_MAX) {
    LOGE("Daemon module count %zu exceeds the limit %u", len, REZYGISKD_MODULES_MAX);
    close(fd);
    return false;
  }
  if (len == 0) {
    close(fd);
    return true;
  }

  modules->modules = calloc(len, sizeof(char *));
  if (!modules->modules) {
    PLOGE("allocating modules name memory");

    close(fd);

    return false;
  }
  modules->modules_count = len;

  for (size_t i = 0; i < len; i++) {
    char *lib_path = read_string(fd);
    if (!lib_path) {
      PLOGE("reading module lib_path");

      modules->modules_count = i;
      free_modules(modules);

      close(fd);

      return false;
    }

    modules->modules[i] = lib_path;
  }

  close(fd);

  return true;
}

void free_modules(struct zygisk_modules *modules) {
  for (size_t i = 0; i < modules->modules_count; i++) {
    free(modules->modules[i]);
  }

  free(modules->modules);
  modules->modules = NULL;
  modules->modules_count = 0;
}

int rezygiskd_connect_companion(size_t index) {
  int fd = rezygiskd_connect(1);
  if (fd == -1) return -1;

  ssize_t ret = write_uint8_t(fd, (uint8_t)RequestCompanionSocket);
  if (ret != (ssize_t)sizeof(uint8_t)) {
    LOGE("Failed to write RequestCompanionSocket action: %zd", ret);
    close(fd);
    return -1;
  }

  ret = write_size_t(fd, index);
  if (ret != (ssize_t)sizeof(index)) {
    LOGE("Failed to write companion index: %zd", ret);
    close(fd);
    return -1;
  }

  uint8_t res = 0;
  ret = read_uint8_t(fd, &res);
  if (ret != (ssize_t)sizeof(res)) {
    LOGE("Failed to read companion socket result: %zd", ret);
    close(fd);
    return -1;
  }

  if (res == 1) return fd;

  close(fd);
  return -1;
}

int rezygiskd_get_module_dir(size_t index) {
  int fd = rezygiskd_connect(1);
  if (fd == -1) return -1;

  safe_write(write_uint8_t(fd, (uint8_t)GetModuleDir), "GetModuleDir action", return -1);
  safe_write(write_size_t(fd, index), "module index", return -1);

  int dirfd = read_fd(fd);

  close(fd);

  return dirfd;
}

void rezygiskd_zygote_restart() {
  int fd = rezygiskd_connect(1);
  if (fd == -1) return;

  safe_write(write_uint8_t(fd, (uint8_t)ZygoteRestart), "ZygoteRestart action", return);

  close(fd);
}

bool rezygiskd_update_mns(enum mount_namespace_state nms_state, char *buf, size_t buf_size) {
  int fd = rezygiskd_connect(1);
  if (fd == -1) return false;

  safe_write(write_uint8_t(fd, (uint8_t)UpdateMountNamespace), "UpdateMountNamespace action", return false);
  safe_write(write_uint32_t(fd, (uint32_t)getpid()), "pid", return false);
  safe_write(write_uint8_t(fd, (uint8_t)nms_state), "mount namespace state", return false);

  uint32_t target_pid = 0;
  safe_read(read_uint32_t(fd, &target_pid), "target pid", return false);

  uint32_t target_fd = 0;
  safe_read(read_uint32_t(fd, &target_fd), "target fd", return false);

  if (target_fd == 0) {
    LOGE("Failed to get target fd");

    close(fd);

    return false;
  }

  int path_len = snprintf(buf, buf_size, "/proc/%u/fd/%u", target_pid, target_fd);
  if (path_len < 0 || (size_t)path_len >= buf_size) {
    LOGE("Mount namespace fd path does not fit the caller buffer");
    close(fd);
    return false;
  }

  close(fd);

  return true;
}

bool rezygiskd_remove_module(size_t index) {
  int fd = rezygiskd_connect(1);
  if (fd == -1) return false;

  safe_write(write_uint8_t(fd, (uint8_t)RemoveModule), "RemoveModule action", return false);
  safe_write(write_size_t(fd, index), "module index", return false);

  uint8_t res = 0;
  safe_read(read_uint8_t(fd, &res), "remove module result", return false);

  close(fd);

  return res == 1;
}

#undef safe_read
#undef safe_write
