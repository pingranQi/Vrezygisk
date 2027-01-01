#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <stdbool.h>

#include <dlfcn.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/types.h>

#include <linux/limits.h>
#include <pthread.h>
#include <unistd.h>

#define LOG_TAG "zygiskd-companion" LP_SELECT("32", "64")

#include "utils.h"

typedef void (*zygisk_companion_entry)(int);

#define MEOW_WHEEL_MODULE_NAME "meow-wheel"
extern void meow_wheel_companion_entry(int module_fd);

struct companion_module_thread_args {
  int fd;
  zygisk_companion_entry entry;
  pthread_mutex_t lock;
  pthread_cond_t cond;
  bool ready;
  bool cancelled;
};

zygisk_companion_entry load_module(int fd) {
  char path[PATH_MAX];
  snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);

  void *handle = dlopen(path, RTLD_NOW);
  if (!handle) {
    LOGE("Failed to dlopen module: %s", dlerror());

    return NULL;
  }

  void *entry = dlsym(handle, "zygisk_companion_entry");
  if (!entry) {
    LOGE("Failed to dlsym zygisk_companion_entry: %s", dlerror());

    dlclose(handle);

    return NULL;
  }

  return (zygisk_companion_entry)entry;
}

/* WARNING: Dynamic memory based */
void *entry_thread(void *arg) {
  struct companion_module_thread_args *args = (struct companion_module_thread_args *)arg;

  int fd = args->fd;
  zygisk_companion_entry module_entry = args->entry;

  /* Do not enter module code until the requester has received its success byte. */
  pthread_mutex_lock(&args->lock);
  while (!args->ready) {
    if (pthread_cond_wait(&args->cond, &args->lock) != 0) {
      args->cancelled = true;
      break;
    }
  }
  bool cancelled = args->cancelled;
  pthread_mutex_unlock(&args->lock);
  pthread_cond_destroy(&args->cond);
  pthread_mutex_destroy(&args->lock);
  if (cancelled) {
    close(fd);
    free(args);
    return NULL;
  }

  struct stat st0 = { 0 };
  if (fstat(fd, &st0) == -1) {
    LOGE(" - Failed to get initial client fd stats: %s", strerror(errno));

    /* The worker owns this descriptor even when its initial validation fails. */
    close(fd);
    free(args);

    return NULL;
  }

  module_entry(fd);

  /*
   * Close only if the descriptor still refers to the same object. Comparing
   * device, inode and file type reduces the chance of closing an unrelated fd
   * that the module allocated after it closed the original descriptor.
   */
  struct stat st1;
  if (fstat(fd, &st1) == 0 &&
      st0.st_dev == st1.st_dev &&
      st0.st_ino == st1.st_ino &&
      (st0.st_mode & S_IFMT) == (st1.st_mode & S_IFMT)) {
    close(fd);
  }

  free(args);

  return NULL;
}

/* WARNING: Dynamic memory based */
void companion_entry(int fd) {
  /* Ignore SIGPIPE before the initial handshake as well as per-request writes. */
  struct sigaction sa = { .sa_handler = SIG_IGN };
  sigaction(SIGPIPE, &sa, NULL);

  LOGI("New companion entry.\n - Client fd: %d\n", fd);

  char name[256 + 1];
  ssize_t ret = read_string(fd, name, sizeof(name));
  if (ret == -1) {
    LOGE("Failed to read module name");

    goto cleanup;
  }

  LOGI(" - Module name: \"%s\"", name);

  zygisk_companion_entry module_entry = NULL;
  if (strcmp(name, MEOW_WHEEL_MODULE_NAME) == 0) {
    module_entry = meow_wheel_companion_entry;
    LOGI(" - Using built-in Meow Wheel companion");
  } else {
    int library_fd = read_fd(fd);
    if (library_fd == -1) {
      LOGE("Failed to receive library fd");
      goto cleanup;
    }

    LOGI(" - Library fd: %d", library_fd);
    module_entry = load_module(library_fd);
    close(library_fd);
  }

  if (module_entry == NULL) {
    LOGE(" - No companion module entry for module: %s", name);

    ret = write_uint8_t(fd, 0);
    ASSURE_SIZE_WRITE("ZygiskdCompanion", "module_entry", ret, sizeof(uint8_t), goto cleanup);

    goto cleanup;
  } else {
    LOGI(" - Module entry found");

    ret = write_uint8_t(fd, 1);
    ASSURE_SIZE_WRITE("ZygiskdCompanion", "module_entry", ret, sizeof(uint8_t), goto cleanup);
  }

  while (1) {
    if (!check_unix_socket(fd, true)) {
      LOGE("Something went wrong in companion. Bye!");

      break;
    }

    int client_fd = read_fd(fd);
    if (client_fd == -1) {
      LOGE("Failed to receive client fd");

      break;
    }

    struct companion_module_thread_args *args = malloc(sizeof(struct companion_module_thread_args));
    if (args == NULL) {
      LOGE("Failed to allocate memory for thread args");

      close(client_fd);

      /* A single request allocation failure must not kill the companion. */
      continue;
    }

    args->fd = client_fd;
    args->entry = module_entry;
    args->ready = false;
    args->cancelled = false;
    if (pthread_mutex_init(&args->lock, NULL) != 0) {
      LOGE(" - Failed to initialize companion worker mutex");
      close(client_fd);
      free(args);
      continue;
    }
    if (pthread_cond_init(&args->cond, NULL) != 0) {
      LOGE(" - Failed to initialize companion worker condition");
      pthread_mutex_destroy(&args->lock);
      close(client_fd);
      free(args);
      continue;
    }

    LOGI("New companion request.\n - Module name: %s\n - Client fd: %d\n", name, client_fd);

    pthread_t thread;
    if (pthread_create(&thread, NULL, entry_thread, (void *)args) != 0) {
      LOGE(" - Failed to create thread for companion module");
      pthread_cond_destroy(&args->cond);
      pthread_mutex_destroy(&args->lock);
      close(client_fd);
      free(args);
      continue;
    }

    if (pthread_detach(thread) != 0) {
      LOGE(" - Failed to detach companion worker");
      pthread_mutex_lock(&args->lock);
      args->cancelled = true;
      args->ready = true;
      pthread_cond_signal(&args->cond);
      pthread_mutex_unlock(&args->lock);
      pthread_join(thread, NULL);
      continue;
    }

    /* Publish success only after a worker exists; release it after the handshake. */
    ret = write_uint8_t(client_fd, 1);
    pthread_mutex_lock(&args->lock);
    args->cancelled = (ret != sizeof(uint8_t));
    args->ready = true;
    pthread_cond_signal(&args->cond);
    pthread_mutex_unlock(&args->lock);

    if (ret != sizeof(uint8_t)) {
      LOGE("Failed to send companion hand-off response: expected %zu, got %zd",
           sizeof(uint8_t), ret);
      /* Worker owns and closes client_fd after observing cancellation. */
      continue;
    }
  }

  cleanup:
    close(fd);
    LOGE("Companion thread exited");

    exit(0);
}
