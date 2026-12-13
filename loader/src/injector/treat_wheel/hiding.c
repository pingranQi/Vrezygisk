#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <pthread.h>
#include <string.h>
#include <fcntl.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <mntent.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/syscall.h>

#include <sched.h>
#include <unistd.h>
#include <limits.h>

#include "utils.h"
#include "elf_util.h"

#include "module.h"

int do_gsi_hiding(JNIEnv *tw_env) {
  (void)tw_env;

  LOGI("GH: GSI hiding is enabled, hiding traces.");

  if (getenv("PHH_STEP1")) unsetenv("PHH_STEP1");
  if (getenv("PHH_STEP2")) unsetenv("PHH_STEP2");
  if (getenv("PHH_STEP3")) unsetenv("PHH_STEP3");

  LOGI("GH: Finished hiding GSI traces.");

  return 1;
}

int do_zygote_mountinfo_leak_hiding(JNIEnv *tw_env) {
  (void)tw_env;
  LOGI("ZMLH: refreshing this process' Bionic mount-entry buffer");

  int pipes[2];
  if (pipe(pipes) == -1) {
    PLOGE("ZMLH: pipe");
    return 0;
  }

  pid_t child = fork();
  if (child == -1) {
    PLOGE("ZMLH: fork");
    close(pipes[0]);
    close(pipes[1]);
    return 0;
  }

  if (child == 0) {
    close(pipes[0]);
    uintptr_t line_address = 0;
    FILE *fp = setmntent("/proc/self/mounts", "r");
    if (!fp) _exit(1);

    struct mntent *entry;
    while ((entry = getmntent(fp)) != NULL)
      line_address = (uintptr_t)entry->mnt_fsname;
    endmntent(fp);

    if (!line_address) _exit(1);
    char line[1024];
    memcpy(line, (const void *)line_address, sizeof(line));
    bool ok = write_loop(pipes[1], line, sizeof(line)) == (ssize_t)sizeof(line) &&
              write_loop(pipes[1], &line_address, sizeof(line_address)) == (ssize_t)sizeof(line_address);
    close(pipes[1]);
    _exit(ok ? 0 : 1);
  }

  close(pipes[1]);
  char line[1024];
  uintptr_t line_address = 0;
  bool ok = read_loop(pipes[0], line, sizeof(line)) == (ssize_t)sizeof(line) &&
            read_loop(pipes[0], &line_address, sizeof(line_address)) == (ssize_t)sizeof(line_address);
  close(pipes[0]);
  int status = 0;
  while (waitpid(child, &status, 0) == -1 && errno == EINTR) {}
  if (!ok || !WIFEXITED(status) || WEXITSTATUS(status) != 0 || !line_address) {
    LOGE("ZMLH: unable to obtain Bionic mount-entry buffer");
    return 0;
  }

  memcpy((void *)line_address, line, sizeof(line));
  return 1;
}

int do_revanced_mounts_umount(JNIEnv *tw_env, const char *process_name) {
  (void)tw_env;
  LOGI("RVU: scanning active module tw_config files");

  DIR *modules = opendir("/data/adb/modules");
  if (!modules) {
    PLOGE("RVU: open modules directory");
    return 0;
  }

  bool enabled = false;
  struct dirent *entry;
  while ((entry = readdir(modules)) != NULL) {
    if (entry->d_name[0] == '.') continue;
    char path[PATH_MAX];
    int n = snprintf(path, sizeof(path), "/data/adb/modules/%s/disable", entry->d_name);
    if (n < 0 || (size_t)n >= sizeof(path) || access(path, F_OK) == 0) continue;
    n = snprintf(path, sizeof(path), "/data/adb/modules/%s/tw_config", entry->d_name);
    if (n < 0 || (size_t)n >= sizeof(path)) continue;

    FILE *fp = fopen(path, "r");
    if (!fp) continue;
    char type[32] = {0};
    bool allow_umount = false;
    char line[256];
    while (fgets(line, sizeof(line), fp)) {
      if (str_starts_with(line, "module_type=")) {
        snprintf(type, sizeof(type), "%s", line + sizeof("module_type=") - 1);
        type[strcspn(type, "\r\n")] = '\0';
      } else if (str_starts_with(line, "allow_umount=")) {
        allow_umount = strncmp(line + sizeof("allow_umount=") - 1, "true", 4) == 0;
      }
    }
    fclose(fp);
    if (allow_umount && (str_equal(type, "revanced") || str_equal(type, "morphe"))) {
      enabled = true;
      break;
    }
  }
  closedir(modules);
  if (!enabled) return 1;

  /* Read mount targets from init's namespace, then detach matching paths in this app namespace. */
  struct mountsinfo *mounts = parse_mountinfo("/proc/1/mountinfo");
  if (!mounts) {
    LOGW("RVU: unable to parse PID 1 mountinfo; skipping");
    return 1;
  }

  char package[PATH_MAX];
  snprintf(package, sizeof(package), "%s", process_name ? process_name : "");
  char *colon = strchr(package, ':');
  if (colon) *colon = '\0';

  size_t unmounted = 0;
  for (size_t i = 0; i < mounts->size; i++) {
    const char *target = mounts->mounts[i].target;
    static const char prefix[] = "/data/app/";
    if (!target || strncmp(target, prefix, sizeof(prefix) - 1) != 0) continue;

    const char *app = strchr(target + sizeof(prefix) - 1, '/');
    if (!app || !app[1]) continue;
    app++;
    char target_package[PATH_MAX];
    snprintf(target_package, sizeof(target_package), "%s", app);
    char *suffix = strchr(target_package, '-');
    if (suffix) *suffix = '\0';
    if (package[0] && strcmp(package, target_package) == 0) continue;

    if (umount2(target, MNT_DETACH) == 0) {
      unmounted++;
      LOGD("RVU: detached %s", target);
    } else if (errno != EINVAL && errno != ENOENT && errno != EBUSY) {
      PLOGE("RVU: umount2 %s", target);
    }
  }

  free_mountsinfo(mounts);
  LOGI("RVU: detached %zu ReVanced/Morphe app mounts", unmounted);
  return 1;
}

int do_custom_font_loading(JNIEnv *tw_env) {
  if (!tw_env) return 0;
  LOGI("CFL: scanning module font directories");

  int *fds = NULL;
  size_t count = 0, capacity = 0;
  DIR *modules = opendir("/data/adb/modules");
  if (!modules) {
    PLOGE("CFL: open modules directory");
    return 0;
  }

  struct dirent *module;
  while ((module = readdir(modules)) != NULL) {
    if (module->d_name[0] == '.') continue;
    char disable_path[PATH_MAX];
    int n = snprintf(disable_path, sizeof(disable_path), "/data/adb/modules/%s/disable", module->d_name);
    if (n < 0 || (size_t)n >= sizeof(disable_path) || access(disable_path, F_OK) == 0) continue;

    static const char *subdirs[] = {"system/fonts", "product/fonts"};
    for (size_t d = 0; d < sizeof(subdirs) / sizeof(subdirs[0]); d++) {
      char dir_path[PATH_MAX];
      n = snprintf(dir_path, sizeof(dir_path), "/data/adb/modules/%s/%s", module->d_name, subdirs[d]);
      if (n < 0 || (size_t)n >= sizeof(dir_path)) continue;
      DIR *font_dir = opendir(dir_path);
      if (!font_dir) continue;

      struct dirent *font;
      while ((font = readdir(font_dir)) != NULL) {
        if (font->d_name[0] == '.') continue;
        char font_path[PATH_MAX];
        n = snprintf(font_path, sizeof(font_path), "%s/%s", dir_path, font->d_name);
        if (n < 0 || (size_t)n >= sizeof(font_path)) continue;
        struct stat st;
        if (fstatat(dirfd(font_dir), font->d_name, &st, 0) == -1 || !S_ISREG(st.st_mode)) continue;

        int fd = open(font_path, O_RDONLY | O_CLOEXEC);
        if (fd == -1) continue;
        if (count == capacity) {
          size_t next = capacity ? capacity * 2 : 16;
          if (next < capacity || next > SIZE_MAX / sizeof(int)) {
            close(fd);
            continue;
          }
          int *grown = realloc(fds, next * sizeof(int));
          if (!grown) {
            close(fd);
            continue;
          }
          fds = grown;
          capacity = next;
        }
        fds[count++] = fd;
      }
      closedir(font_dir);
    }
  }
  closedir(modules);
  if (count == 0) {
    free(fds);
    return 1;
  }

  jclass font_class = (*tw_env)->FindClass(tw_env, "android/graphics/Typeface");
  if (!font_class) {
    if ((*tw_env)->ExceptionCheck(tw_env)) (*tw_env)->ExceptionClear(tw_env);
    goto font_cleanup;
  }
  jmethodID warm_up = (*tw_env)->GetStaticMethodID(tw_env, font_class, "nativeWarmUpCache", "(Ljava/lang/String;)V");
  if (!warm_up) {
    if ((*tw_env)->ExceptionCheck(tw_env)) (*tw_env)->ExceptionClear(tw_env);
    (*tw_env)->DeleteLocalRef(tw_env, font_class);
    goto font_cleanup;
  }

  bool failed = false;
  for (size_t i = 0; i < count; i++) {
    char fd_path[64];
    int n = snprintf(fd_path, sizeof(fd_path), "/proc/self/fd/%d", fds[i]);
    if (n < 0 || (size_t)n >= sizeof(fd_path)) { failed = true; break; }
    jstring path = (*tw_env)->NewStringUTF(tw_env, fd_path);
    if (!path) {
      if ((*tw_env)->ExceptionCheck(tw_env)) (*tw_env)->ExceptionClear(tw_env);
      failed = true;
      break;
    }
    (*tw_env)->CallStaticVoidMethod(tw_env, font_class, warm_up, path);
    (*tw_env)->DeleteLocalRef(tw_env, path);
    if ((*tw_env)->ExceptionCheck(tw_env)) {
      (*tw_env)->ExceptionClear(tw_env);
      failed = true;
      break;
    }
  }
  (*tw_env)->DeleteLocalRef(tw_env, font_class);
  for (size_t i = 0; i < count; i++) close(fds[i]);
  free(fds);
  return failed ? 0 : 1;

font_cleanup:
  for (size_t i = 0; i < count; i++) close(fds[i]);
  free(fds);
  return 0;
}

int do_denylist_logic_inversion(JNIEnv *tw_env, uint32_t flags) {
  (void)tw_env;
  if ((flags & PROCESS_IS_MANAGER) != 0) return 1;
  return update_mnt_ns((flags & PROCESS_ON_DENYLIST) ? Mounted : Clean) ? 1 : 0;
}

struct AtExitEntry {
  void (*func_ptr)(void*);
  void *arg;
  void *dso_handle;
};

struct AtExitArray {
  struct AtExitEntry *array_;
  size_t size_;
  size_t extracted_count_;
  size_t capacity_;
  // An entry can be appended by a __cxa_finalize callback. Track the number of appends so we
  // restart concurrent __cxa_finalize passes.
  uint64_t total_appends_;
};

static size_t system_page_size = 0;

static inline uintptr_t _page_start(uintptr_t addr) {
  return addr & ~((uintptr_t)system_page_size - 1u);
}

static inline bool _page_end(uintptr_t addr, uintptr_t *out) {
  uintptr_t mask = (uintptr_t)system_page_size - 1u;
  if (addr > UINTPTR_MAX - mask) return false;
  *out = (addr + mask) & ~mask;
  return true;
}

static bool set_writable(struct AtExitArray *array, bool writable, size_t start_idx, size_t num_entries) {
  if (array == NULL) return false;
  if (num_entries == 0) return true;
  if (array->array_ == NULL || system_page_size == 0) return false;
  if (start_idx > SIZE_MAX / sizeof(struct AtExitEntry) ||
      num_entries > SIZE_MAX / sizeof(struct AtExitEntry)) return false;

  size_t start_offset = start_idx * sizeof(struct AtExitEntry);
  size_t span = num_entries * sizeof(struct AtExitEntry);
  uintptr_t base = (uintptr_t)array->array_;
  if (start_offset > UINTPTR_MAX - base) return false;
  uintptr_t start_addr = base + start_offset;
  if (span > UINTPTR_MAX - start_addr) return false;
  uintptr_t end_addr = start_addr + span;
  uintptr_t page_end = 0;
  uintptr_t page_start = _page_start(start_addr);
  if (!_page_end(end_addr, &page_end) || page_end <= page_start) return false;

  int prot = PROT_READ | (writable ? PROT_WRITE : 0);
  if (mprotect((void *)page_start, (size_t)(page_end - page_start), prot) != 0) {
    LOGE("Failed to mprotect atexit array: %s", strerror(errno));
    return false;
  }

  LOGD("Atexit array set to %s writable for [%p, %p)",
       writable ? "read/write" : "read-only", (void *)page_start, (void *)page_end);
  return true;
}

struct map_range {
  uintptr_t start;
  uintptr_t end;
};

int do_atexit_hiding(JNIEnv *tw_env) {
  (void)tw_env;

  LOGI("AH: Atexit hiding is enabled, hiding traces.");

  long new_system_page_size = sysconf(_SC_PAGESIZE);
  if (new_system_page_size <= 0) {
    LOGE("AH: Failed to get system page size");

    return 0;
  }
  system_page_size = (size_t)new_system_page_size;
  if ((system_page_size & (system_page_size - 1u)) != 0) {
    LOGE("AH: Unexpected non-power-of-two page size: %zu", system_page_size);
    return 0;
  }

  struct elf_img *libc = elf_create("libc.so", NULL);
  if (!libc) {
    LOGE("AH: Failed to create elf image for libc.so");

    return 0;
  }

  struct AtExitArray *atexit_array = (struct AtExitArray *)getSymbAddress(libc, "_ZL7g_array.0");
  if (!atexit_array) {
    atexit_array = (struct AtExitArray *)getSymbAddress(libc, "_ZL7g_array");
    if (!atexit_array) {
      LOGE("AH: Failed to find atexit array");

      elf_destroy(libc);

      return 0;
    }
  }

  pthread_mutex_t *atexit_lock = (pthread_mutex_t *)getSymbAddressByPrefix(libc, "_ZL13g_atexit_lock");
  if (!atexit_lock) {
    LOGE("AH: Failed to find atexit lock");

    elf_destroy(libc);

    return 0;
  }

  int lock_result = pthread_mutex_lock(atexit_lock);
  if (lock_result != 0) {
    LOGE("AH: Failed to lock atexit array: %s", strerror(lock_result));
    elf_destroy(libc);
    return 0;
  }

  size_t old_size = atexit_array->size_;
  if (old_size > atexit_array->capacity_ || (old_size != 0 && atexit_array->array_ == NULL)) {
    LOGE("AH: Invalid atexit array bounds (size=%zu capacity=%zu)", old_size, atexit_array->capacity_);
    pthread_mutex_unlock(atexit_lock);
    elf_destroy(libc);
    return 0;
  }

  if (!set_writable(atexit_array, true, 0, old_size)) {
    pthread_mutex_unlock(atexit_lock);
    elf_destroy(libc);
    return 0;
  }

  LOGD("AH: Found atexit array at %p with size %zu and capacity %zu", (void *)atexit_array->array_, atexit_array->size_, atexit_array->capacity_);

  /* Locate ART's contiguous atexit block; Zygisk handlers are appended after ART. */
  size_t libart_block_i = 0;
  size_t libart_block_candidate_entries = 0;
  bool found_libart_block = false;
  for (size_t i = atexit_array->size_; i > 0; i--) {
    struct AtExitEntry *entry = &atexit_array->array_[i - 1];
    if (entry->func_ptr == NULL) continue;

    Dl_info info;
    if (dladdr((void *)entry->func_ptr, &info) == 0) {
      LOGE("AH: Failed to get dladdr for atexit entry at index %zu (%p), skipping", i - 1, (void *)entry->func_ptr);
      continue;
    }

    if (info.dli_fname != NULL && strstr(info.dli_fname, "libart.so") != NULL) {
      if (!found_libart_block) libart_block_i = i - 1;
      found_libart_block = true;
      libart_block_candidate_entries++;
      if (libart_block_candidate_entries >= 5) {
        LOGD("AH: Found 5 consecutive libart entries, stopping at index %zu.", i - 1);
        break;
      }
      continue;
    }

    found_libart_block = false;
    libart_block_i = 0;
    libart_block_candidate_entries = 0;
  }

  if (!found_libart_block || libart_block_i == 0) {
    LOGE("AH: Failed to find a contiguous libart block, skipping.");
    if (!set_writable(atexit_array, false, 0, old_size))
      LOGE("AH: Failed to restore atexit array page protections");
    pthread_mutex_unlock(atexit_lock);
    elf_destroy(libc);
    return 0;
  }

  for (size_t i = libart_block_i; i < atexit_array->size_; i++) {
    struct AtExitEntry *entry = &atexit_array->array_[i];
    if (entry->func_ptr != NULL) continue;

    if (i + 1 < atexit_array->size_) {
      memmove(&atexit_array->array_[i], &atexit_array->array_[i + 1],
              (atexit_array->size_ - i - 1) * sizeof(struct AtExitEntry));
    }

    atexit_array->size_--;
    memset(&atexit_array->array_[atexit_array->size_], 0, sizeof(struct AtExitEntry));
    if (atexit_array->total_appends_ > 0) atexit_array->total_appends_--;
    else LOGW("AH: atexit append counter was already zero");
    if (atexit_array->extracted_count_ > 0) atexit_array->extracted_count_--;
    else LOGW("AH: atexit extracted counter was already zero");

    LOGD("AH: Removed atexit entry at index %zu, new size is %zu", i, atexit_array->size_);
    i--;
  }

  /* Restore every page made writable, including pages beyond the shortened size. */
  if (!set_writable(atexit_array, false, 0, old_size)) {
    LOGE("AH: Failed to restore atexit array page protections");
    pthread_mutex_unlock(atexit_lock);
    elf_destroy(libc);
    return 0;
  }

  pthread_mutex_unlock(atexit_lock);

  elf_destroy(libc);

  LOGI("AH: Finished hiding __cxa_atexit traces.");

  return 1;
}

typedef void SoInfo;

static int find_linker_name_cb(struct dl_phdr_info *info, size_t size, void *data) {
  (void) size;

  if (!info->dlpi_name || !strstr(info->dlpi_name, "/linker")) return 0;

  *(const char **)data = info->dlpi_name;

  return 1;
}

int do_frida_hiding(JNIEnv *tw_env) {
  (void)tw_env;

  LOGI("FH: Frida hiding is enabled, hiding traces.");

  struct elf_img *linker = elf_create("/linker", NULL);
  if (!linker) {
    LOGE("FH: Failed to create elf image for linker");

    return 0;
  }

  void (*protected_data_protect)(void) = (void (*)(void))getSymbAddress(linker, "__dl__ZN18ProtectedDataGuardD2Ev");
  if (!protected_data_protect)
    protected_data_protect = (void (*)(void))getSymbAddress(linker, "__dl__ZN18ProtectedDataGuardD1Ev");

  void (*protected_data_unprotect)(void) = (void (*)(void))getSymbAddress(linker, "__dl__ZN18ProtectedDataGuardC2Ev");
  if (!protected_data_unprotect)
    protected_data_unprotect = (void (*)(void))getSymbAddress(linker, "__dl__ZN18ProtectedDataGuardC1Ev");

  void (*protect_data)(void *, int) = NULL;
  if (!protected_data_protect || !protected_data_unprotect) {
    protect_data = (void (*)(void *, int))getSymbAddress(linker, "__dl__ZN18ProtectedDataGuard12protect_dataEi");
    if (!protect_data) {
      LOGE("FH: Failed to find ProtectedDataGuard symbols");

      elf_destroy(linker);

      return 0;
    }
  }

  const char *linker_name = NULL;
  dl_iterate_phdr(find_linker_name_cb, &linker_name);

  if (!linker_name) {
    LOGE("FH: Failed to find linker name");

    elf_destroy(linker);

    return 0;
  }

  void (*soinfo_unload)(SoInfo *) = (void (*)(SoInfo *))getSymbAddressByPrefix(linker, "__dl__ZL13soinfo_unloadP6soinfo");
  if (!soinfo_unload) {
    LOGE("FH: Failed to find soinfo_unload");

    elf_destroy(linker);

    return 0;
  }

  SoInfo *(*solist_get_head)(void) = (SoInfo *(*)(void))getSymbAddress(linker, "__dl__Z15solist_get_headv");
  if (!solist_get_head) {
    LOGE("FH: Failed to find solist_get_head");

    elf_destroy(linker);

    return 0;
  }

  SoInfo *head = solist_get_head();
  if (!head) {
    LOGE("FH: solist_get_head returned NULL");

    elf_destroy(linker);

    return 0;
  }

  LOGI("FH: Found head of SoInfo list at %p", head);

  SoInfo *somain = getSymbValueByPrefix(linker, "__dl__ZL6somain");
  if (somain == NULL) {
    LOGE("FH: Failed to find somain __dl__ZL6somain");

    elf_destroy(linker);

    return 0;
  }

  SoInfo *(*solist_get_vdso)(void) = (SoInfo *(*)(void))getSymbAddress(linker, "__dl__Z15solist_get_vdsov");
  if (solist_get_vdso == NULL) {
    LOGE("FH: Failed to find solist_get_vdso");

    elf_destroy(linker);

    return 0;
  }

  SoInfo *vdso = solist_get_vdso();
  LOGI("FH: Found vdso at %p", vdso);

  SoInfo *solinker = getSymbValueByPrefix(linker, "__dl__ZL8solinker");
  if (solinker == NULL) {
    LOGE("FH: Failed to find solinker __dl__ZL8solinker");

    elf_destroy(linker);

    return 0;
  }

  LOGD("FH: Found solinker at %p", solinker);

  int solist_next_offset = -1;
  int solist_size_offset = -1;
  int solist_link_map_offset = -1;
  int solist_size_constructors_called_offset = -1;

  for (size_t i = 0; i < 1024 / sizeof(void *); i++) {
    SoInfo *possible_next = *(void **)((uintptr_t)solist_get_head() + i * sizeof(void *));

    if (solist_next_offset == -1 && (possible_next == somain || possible_next == solinker || (vdso != NULL && possible_next == vdso)))
      solist_next_offset = i * sizeof(void *);

    size_t possible_size_of_somain = *(size_t *)((uintptr_t)somain + i * sizeof(void *));

    if (solist_size_offset == -1 && (possible_size_of_somain < 0x100000 && possible_size_of_somain > 0x100))
      solist_size_offset = i * sizeof(void *);

    if (solist_size_constructors_called_offset == -1) {
      uintptr_t field_solinker = (uintptr_t)solinker + i * sizeof(void *);
      struct link_map *map = (struct link_map *)field_solinker;

      size_t index_gap = (sizeof(struct link_map) + sizeof(void *) - 1) / sizeof(void *);
      uintptr_t look_forward = (uintptr_t)field_solinker + index_gap * sizeof(void *);

      bool *is_constructors_called = (bool *)look_forward;
      if (*is_constructors_called == true && map->l_addr == (ElfW(Addr))linker->base && map->l_name == linker_name) {
        solist_link_map_offset = i * sizeof(void *);
        solist_size_constructors_called_offset = look_forward - (uintptr_t)solinker;
      }
    }

    if (solist_next_offset != -1 && solist_size_offset != -1 && solist_size_constructors_called_offset != -1) break;
  }

  if (solist_next_offset == -1 || solist_size_offset == -1 || solist_size_constructors_called_offset == -1) {
    LOGE("FH: Failed to find solist_next offset, solist_size_offset or solist_size_constructors_called_offset");

    elf_destroy(linker);

    return 0;
  }

  LOGI("FH: Found solist_next offset at %d", solist_next_offset);
  LOGI("FH: Found solist_size_offset at %d", solist_size_offset);
  LOGI("FH: Found solist_size_constructors_called_offset at %d", solist_size_constructors_called_offset);

  bool found_frida = false;
  for (SoInfo *so = head; so; so = *(SoInfo **)((uintptr_t)so + solist_next_offset)) {
    const char *realpath = ((struct link_map *)((uintptr_t)so + solist_link_map_offset))->l_name;
    if (!realpath || (!str_equal(realpath, "/memfd:frida-agent-64.so") && !str_equal(realpath, "/memfd:frida-agent-32.so"))) continue;

    LOGI("FH: Found frida SoInfo at %p with realpath %s, removing from list", so, realpath);

    found_frida = true;

    if (protect_data) protect_data(NULL, PROT_READ | PROT_WRITE);
    else protected_data_unprotect();

    *(size_t *)((uintptr_t)so + solist_size_offset) = 0;
    *(bool *)((uintptr_t)so + solist_size_constructors_called_offset) = false;
    soinfo_unload(so);

    if (protect_data) protect_data(NULL, PROT_READ);
    else protected_data_protect();

    break;
  }

  if (found_frida) {
    size_t *g_module_load_counter = (size_t *)getSymbAddress(linker, "__dl__ZL21g_module_load_counter");
    if (g_module_load_counter) {
      LOGI("FH: Found g_module_load_counter at %p, decrementing", (void *)g_module_load_counter);

      (*g_module_load_counter)--;
    }

    size_t *g_module_unload_counter = (size_t *)getSymbAddress(linker, "__dl__ZL23g_module_unload_counter");
    if (g_module_unload_counter) {
      LOGI("FH: Found g_module_unload_counter at %p, decrementing", (void *)g_module_unload_counter);

      (*g_module_unload_counter)--;
    }
  }

  elf_destroy(linker);

  LOGI("FH: Finished hiding Frida traces.");

  return 1;
}
