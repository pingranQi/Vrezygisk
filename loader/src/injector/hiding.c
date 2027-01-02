#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <signal.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "hiding.h"
#include "logging.h"
#include "socket_utils.h"
#include "../common/memory_range.h"

/*
 * Design references: VexZygisk hiding.c, NyaZygisk clean.cpp, and
 * OnyxZygisk clean.cpp. YukiZygisk's documented anonymous_memory policy is
 * also a behavior reference. This is an independent C implementation adapted
 * to ReZygisk's post-specialization lifecycle and module identity.
 *
 * Keep the injector and third-party private mappings, not arbitrary system VMAs.
 */
#define ADB_PREFIX "/data/adb/"
#define REZYGISK_MODULE_PREFIX "/data/adb/modules/rezygisk/"
#define HIDE_MEMFD_NAME "jit-zygote-cache"

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

#ifndef MFD_ALLOW_SEALING
#define MFD_ALLOW_SEALING 0x0002U
#endif

#ifndef MFD_EXEC
#define MFD_EXEC 0x0010U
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

struct hide_target {
  void *start;
  size_t size;
  int perms;
  bool made_readable;
  char *path;
};

struct hide_state {
  dev_t data_dev;
  dev_t self_dev;
  ino_t self_ino;
  struct hide_target *targets;
  size_t count;
  size_t capacity;
};

static int hide_memfd = -1;
static off_t hide_memfd_end = 0;
static bool hide_memfd_refused = false;
static bool hide_memfd_sealed = false;
static bool module_maps_were_hidden = false;
static size_t hide_page_size = 0;

/* Cache and validate the runtime kernel page size once per process. */
static bool initialize_page_size(void) {
  if (hide_page_size != 0) return true;

  long value = sysconf(_SC_PAGESIZE);
  if (value <= 0 || (uintmax_t)value > (uintmax_t)SIZE_MAX ||
      (uintmax_t)value > (uintmax_t)UINTPTR_MAX)
    return false;

  size_t page_size = (size_t)value;
  if (page_size == 0 || (page_size & (page_size - 1)) != 0)
    return false;

  hide_page_size = page_size;
  return true;
}

/* A VMA must be a non-empty, overflow-safe, exact page-granular range. */
static bool mapping_range_valid(uintptr_t start, size_t length) {
  uintptr_t page_start = 0;
  size_t page_length = 0;

  if (hide_page_size == 0 || !memory_range_valid(start, length) ||
      !memory_range_page_span(start, length, hide_page_size,
                              &page_start, &page_length))
    return false;

  return page_start == start && page_length == length;
}

/* mmap/mprotect/mremap ranges used here must be page-sized. */
static bool allocation_length_valid(size_t length) {
  return hide_page_size != 0 && memory_range_valid(0, length) &&
         (length & (hide_page_size - 1)) == 0;
}

/* Validate memfd [offset, offset + length) and return the checked end. */
static bool file_range_valid(off_t offset, size_t length, off_t *end) {
  if (end == NULL || offset < 0 || !allocation_length_valid(length))
    return false;

  const uintmax_t start_value = (uintmax_t)offset;
  const uintmax_t length_value = (uintmax_t)length;
  const uintmax_t max_value = (uintmax_t)INT64_MAX;

  if ((start_value & (uintmax_t)(hide_page_size - 1)) != 0 ||
      start_value > max_value || length_value > max_value - start_value)
    return false;

  const uintmax_t end_value = start_value + length_value;
  off_t converted_end = (off_t)end_value;
  if (converted_end < 0 || (uintmax_t)converted_end != end_value)
    return false;

  *end = converted_end;
  return true;
}

static int checked_ftruncate(int fd, off_t length) {
  if (hide_page_size == 0 || length < 0 ||
      (uintmax_t)length > (uintmax_t)INT64_MAX ||
      ((uintmax_t)length & (uintmax_t)(hide_page_size - 1)) != 0) {
    errno = EINVAL;
    return -1;
  }
  return ftruncate(fd, length);
}

static void *checked_mmap_anon(size_t length, int prot, int flags) {
  if (!allocation_length_valid(length)) {
    errno = EINVAL;
    return MAP_FAILED;
  }

  void *address = mmap(NULL, length, prot, flags, -1, 0);
  if (address != MAP_FAILED &&
      !mapping_range_valid((uintptr_t)address, length)) {
    if (memory_range_valid((uintptr_t)address, length))
      (void)munmap(address, length);
    errno = EOVERFLOW;
    return MAP_FAILED;
  }
  return address;
}

static void *checked_mmap_file(size_t length, int prot, int flags,
                               int fd, off_t offset) {
  off_t checked_end = 0;
  if (!file_range_valid(offset, length, &checked_end)) {
    errno = EINVAL;
    return MAP_FAILED;
  }
  (void)checked_end;

  void *address = mmap(NULL, length, prot, flags, fd, offset);
  if (address != MAP_FAILED &&
      !mapping_range_valid((uintptr_t)address, length)) {
    if (memory_range_valid((uintptr_t)address, length))
      (void)munmap(address, length);
    errno = EOVERFLOW;
    return MAP_FAILED;
  }
  return address;
}

static int checked_mprotect(void *address, size_t length, int prot) {
  if (!mapping_range_valid((uintptr_t)address, length)) {
    errno = EINVAL;
    return -1;
  }
  return mprotect(address, length, prot);
}

static void *checked_mremap(void *old_address, size_t old_size,
                            size_t new_size, int flags, void *new_address) {
  if (!mapping_range_valid((uintptr_t)old_address, old_size) ||
      !allocation_length_valid(new_size) ||
      ((flags & MREMAP_FIXED) != 0 &&
       !mapping_range_valid((uintptr_t)new_address, new_size))) {
    errno = EINVAL;
    return MAP_FAILED;
  }
  return mremap(old_address, old_size, new_size, flags, new_address);
}

static int checked_munmap(void *address, size_t length) {
  if (!mapping_range_valid((uintptr_t)address, length)) {
    errno = EINVAL;
    return -1;
  }
  return munmap(address, length);
}

/*
 * Exclude replacement VMAs from core dumps where the kernel supports it.
 * This is advisory: unsupported kernels must not interrupt map replacement.
 */
static void mark_mapping_dontdump(void *address, size_t length,
                                  const char *path) {
#ifdef MADV_DONTDUMP
  if (madvise(address, length, MADV_DONTDUMP) == -1)
    LOGW("anonymous memory: MADV_DONTDUMP for %s failed with %d: %s (non-fatal)",
         path, errno, strerror(errno));
#else
  (void)address;
  (void)length;
  (void)path;
#endif
}

static bool map_is_a_trace(dev_t dev, ino_t inode, bool is_private,
                           const char *path, const struct hide_state *state) {
  if (!is_private || path == NULL || path[0] == '\0') return false;

  /* Match the injector by identity, even if its path is marked "(deleted)". */
  if (state->self_ino != 0 && dev == state->self_dev && inode == state->self_ino)
    return true;

  if (dev != state->data_dev) return false;

  /* The injector was selected above; do not sweep unrelated files in our own module. */
  if (strncmp(path, REZYGISK_MODULE_PREFIX, sizeof(REZYGISK_MODULE_PREFIX) - 1) == 0)
    return false;

  return strncmp(path, ADB_PREFIX, sizeof(ADB_PREFIX) - 1) == 0;
}

static bool collect_map_line(char *line, struct hide_state *state) {
  line[strcspn(line, "\n")] = '\0';

  uintptr_t start = 0;
  uintptr_t end = 0;
  uintptr_t offset = 0;
  unsigned int dev_major = 0;
  unsigned int dev_minor = 0;
  unsigned long map_inode = 0;
  char perms[5] = { 0 };
  int path_offset = 0;

  if (sscanf(line, "%" PRIxPTR "-%" PRIxPTR " %4s %" PRIxPTR " %x:%x %lu %n",
             &start, &end, perms, &offset, &dev_major, &dev_minor,
             &map_inode, &path_offset) != 7)
    return false;

  if ((perms[0] != 'r' && perms[0] != '-') ||
      (perms[1] != 'w' && perms[1] != '-') ||
      (perms[2] != 'x' && perms[2] != '-') ||
      (perms[3] != 'p' && perms[3] != 's') ||
      path_offset < 0 || (size_t)path_offset > strlen(line) ||
      end <= start) {
    LOGE("anonymous memory: reject malformed maps entry");
    return false;
  }

  const uintmax_t range_value = (uintmax_t)end - (uintmax_t)start;
  if (range_value > (uintmax_t)SIZE_MAX ||
      !mapping_range_valid(start, (size_t)range_value)) {
    LOGE("anonymous memory: reject invalid or unaligned maps range");
    return false;
  }

  while (line[path_offset] != '\0' && isspace((unsigned char)line[path_offset]))
    path_offset++;

  const char *path = line + path_offset;
  dev_t dev = makedev(dev_major, dev_minor);
  ino_t inode = (ino_t)map_inode;
  bool is_private = perms[3] == 'p';

  if (!map_is_a_trace(dev, inode, is_private, path, state))
    return true;

  if (state->count == state->capacity) {
    size_t capacity = state->capacity == 0 ? 8 : state->capacity * 2;
    if (capacity < state->capacity || capacity > SIZE_MAX / sizeof(struct hide_target)) {
      LOGE("anonymous memory: mapping list size overflow");
      return false;
    }

    struct hide_target *grown = realloc(state->targets, capacity * sizeof(struct hide_target));
    if (grown == NULL) {
      PLOGE("anonymous memory: allocate mapping list");
      return false;
    }

    state->targets = grown;
    state->capacity = capacity;
  }

  struct hide_target *target = &state->targets[state->count];
  target->start = (void *)start;
  target->size = (size_t)range_value;
  target->perms = 0;
  if (perms[0] == 'r') target->perms |= PROT_READ;
  if (perms[1] == 'w') target->perms |= PROT_WRITE;
  if (perms[2] == 'x') target->perms |= PROT_EXEC;
  target->made_readable = (target->perms & PROT_READ) == 0;
  target->path = strdup(path);
  if (target->path == NULL) {
    PLOGE("anonymous memory: copy mapping path");
    return false;
  }

  state->count++;
  return true;
}

/*
 * Read a fork-equivalent maps snapshot. The child opens its own /proc/self/maps
 * and passes the fd to the parent, so the target process does not update the
 * access time of its own maps entry while hiding mappings.
 */
static bool collect_maps_snapshot(struct hide_state *state) {
  int sockets[2];
  if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) == -1) {
    PLOGE("anonymous memory: create maps socketpair");
    return false;
  }

  pid_t child = clone(NULL, NULL, SIGCHLD, NULL);
  if (child == -1) {
    PLOGE("anonymous memory: fork maps reader");
    close(sockets[0]);
    close(sockets[1]);
    return false;
  }

  if (child == 0) {
    close(sockets[0]);

    int maps_fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (maps_fd == -1) {
      /* Child must remain async-signal-safe after raw clone(); parent logs non-zero exit. */
      close(sockets[1]);
      _exit(1);
    }

    if (write_fd(sockets[1], maps_fd) == -1) {
      close(maps_fd);
      close(sockets[1]);
      _exit(1);
    }
    close(maps_fd);

    uint8_t ack = 0;
    bool acknowledged = read_uint8_t(sockets[1], &ack) == (ssize_t)sizeof(ack);
    close(sockets[1]);
    _exit(acknowledged ? 0 : 1);
  }

  close(sockets[1]);
  int maps_fd = read_fd(sockets[0]);
  if (maps_fd == -1) {
    close(sockets[0]);
    int status;
    while (waitpid(child, &status, 0) == -1 && errno == EINTR) {}
    return false;
  }

  FILE *maps = fdopen(maps_fd, "r");
  if (maps == NULL) {
    PLOGE("anonymous memory: fdopen maps snapshot");
    close(maps_fd);
    (void)write_uint8_t(sockets[0], 1);
    close(sockets[0]);
    int status;
    while (waitpid(child, &status, 0) == -1 && errno == EINTR) {}
    return false;
  }

  char *line = NULL;
  size_t line_capacity = 0;
  bool complete = true;
  for (;;) {
    errno = 0;
    ssize_t line_size = getline(&line, &line_capacity, maps);
    if (line_size == -1) {
      if (ferror(maps) || errno == ENOMEM) {
        PLOGE("anonymous memory: read maps snapshot");
        complete = false;
      }
      break;
    }

    if (!collect_map_line(line, state)) {
      complete = false;
      break;
    }
  }

  free(line);
  fclose(maps);

  if (write_uint8_t(sockets[0], 1) != (ssize_t)sizeof(uint8_t)) {
    PLOGE("anonymous memory: acknowledge maps reader");
    complete = false;
  }
  close(sockets[0]);

  int status = 0;
  pid_t waited;
  do {
    waited = waitpid(child, &status, 0);
  } while (waited == -1 && errno == EINTR);

  if (waited != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    LOGE("anonymous memory: maps reader did not exit cleanly");
    complete = false;
  }

  return complete;
}

static void free_hide_state(struct hide_state *state) {
  for (size_t i = 0; i < state->count; ++i)
    free(state->targets[i].path);

  free(state->targets);
  state->targets = NULL;
  state->count = 0;
  state->capacity = 0;
}

/*
 * Prefer one executable memfd backing for all replacements. It avoids creating
 * anonymous executable VMAs on kernels where executable memfd mappings are
 * allowed; if policy rejects it, fall back to MAP_ANONYMOUS.
 */
static int get_hide_memfd(void) {
  if (hide_memfd != -1) return hide_memfd;
  if (hide_memfd_refused || hide_memfd_sealed) return -1;

  int fd = (int)syscall(__NR_memfd_create, HIDE_MEMFD_NAME,
                        MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_EXEC);
  if (fd == -1 && errno == EINVAL)
    fd = (int)syscall(__NR_memfd_create, HIDE_MEMFD_NAME, MFD_CLOEXEC | MFD_ALLOW_SEALING);
  if (fd == -1 && errno == EINVAL)
    fd = (int)syscall(__NR_memfd_create, HIDE_MEMFD_NAME, MFD_CLOEXEC);

  if (fd == -1) {
    PLOGE("anonymous memory: create backing memfd");
    hide_memfd_refused = true;
    return -1;
  }

  off_t initial_end = 0;
  bool usable = file_range_valid(0, hide_page_size, &initial_end) &&
                checked_ftruncate(fd, initial_end) == 0;
  void *probe = MAP_FAILED;

  if (usable) {
    probe = checked_mmap_file(hide_page_size, PROT_READ | PROT_WRITE,
                              MAP_SHARED, fd, 0);
    usable = probe != MAP_FAILED;
  }
  if (usable) usable = checked_mprotect(probe, hide_page_size, PROT_EXEC) == 0;
  if (probe != MAP_FAILED) (void)checked_munmap(probe, hide_page_size);

  if (!usable) {
    PLOGE("anonymous memory: executable memfd is not permitted; using anonymous copies");
    close(fd);
    hide_memfd_refused = true;
    return -1;
  }

  hide_memfd = fd;
  return fd;
}

static bool hide_one_map(const struct hide_target *target) {
  if (target == NULL ||
      !mapping_range_valid((uintptr_t)target->start, target->size) ||
      !allocation_length_valid(target->size)) {
    LOGE("anonymous memory: reject invalid target range");
    return false;
  }

  void *copy = checked_mmap_anon(target->size, PROT_READ | PROT_WRITE,
                                 MAP_PRIVATE | MAP_ANONYMOUS);
  if (copy == MAP_FAILED) {
    PLOGE("anonymous memory: allocate replacement for %s", target->path);
    return false;
  }
  mark_mapping_dontdump(copy, target->size, target->path);

  bool original_made_readable = false;
  if (target->made_readable) {
    if (checked_mprotect(target->start, target->size,
                         target->perms | PROT_READ) == -1) {
      PLOGE("anonymous memory: make %s readable", target->path);
      goto cleanup;
    }
    original_made_readable = true;
  }

  memcpy(copy, target->start, target->size);

  /*
   * Prefer a genuinely anonymous replacement. Some SELinux policies reject
   * executable anonymous VMAs; only then retry executable ranges from a
   * memfd-backed JIT-cache mapping, following VexZygisk's compatibility path.
   */
  if (checked_mprotect(copy, target->size, target->perms) == -1) {
    if ((target->perms & PROT_EXEC) == 0) {
      PLOGE("anonymous memory: set replacement permissions for %s", target->path);
      goto cleanup;
    }

    int fd = get_hide_memfd();
    if (fd == -1) {
      LOGW("anonymous memory: executable anonymous mapping denied for %s; memfd fallback unavailable",
           target->path);
      goto cleanup;
    }

    off_t offset = hide_memfd_end;
    off_t file_end = 0;
    if (!file_range_valid(offset, target->size, &file_end)) {
      LOGE("anonymous memory: backing memfd range overflow or misalignment");
      goto cleanup;
    }

    if (checked_ftruncate(fd, file_end) == -1) {
      PLOGE("anonymous memory: grow backing memfd for %s", target->path);
      goto cleanup;
    }

    void *file_copy = checked_mmap_file(target->size,
                                         PROT_READ | PROT_WRITE,
                                         MAP_SHARED, fd, offset);
    if (file_copy == MAP_FAILED) {
      PLOGE("anonymous memory: map executable memfd copy for %s", target->path);
      (void)checked_ftruncate(fd, offset);
      goto cleanup;
    }
    mark_mapping_dontdump(file_copy, target->size, target->path);

    memcpy(file_copy, copy, target->size);
    if (checked_mprotect(file_copy, target->size, target->perms) == -1) {
      PLOGE("anonymous memory: set memfd permissions for %s", target->path);
      if (checked_mprotect(file_copy, target->size, PROT_READ | PROT_WRITE) == 0)
        memset(file_copy, 0, target->size);
      (void)checked_munmap(file_copy, target->size);
      (void)checked_ftruncate(fd, offset);
      goto cleanup;
    }

    __builtin___clear_cache((char *)file_copy, (char *)file_copy + target->size);

    if (checked_mremap(file_copy, target->size, target->size,
                       MREMAP_MAYMOVE | MREMAP_FIXED, target->start) == MAP_FAILED) {
      PLOGE("anonymous memory: replace executable mapping for %s", target->path);
      (void)checked_munmap(file_copy, target->size);
      (void)checked_ftruncate(fd, offset);
      goto cleanup;
    }

    hide_memfd_end = file_end;
    (void)checked_munmap(copy, target->size);
    __builtin___clear_cache((char *)target->start,
                            (char *)target->start + target->size);
    LOGD("anonymous memory: hid executable mapping %s with memfd fallback", target->path);
    return true;
  }

  if (target->perms & PROT_EXEC)
    __builtin___clear_cache((char *)copy, (char *)copy + target->size);

  if (checked_mremap(copy, target->size, target->size,
                     MREMAP_MAYMOVE | MREMAP_FIXED, target->start) == MAP_FAILED) {
    PLOGE("anonymous memory: replace mapping for %s", target->path);
    goto cleanup;
  }

  /* mremap moved the anonymous copy; it must not be unmapped on success. */
  if (target->perms & PROT_EXEC) {
    __builtin___clear_cache((char *)target->start,
                            (char *)target->start + target->size);
  }
  LOGD("anonymous memory: hid %s", target->path);
  return true;

cleanup:
  if (mapping_range_valid((uintptr_t)copy, target->size)) {
    if (checked_mprotect(copy, target->size, PROT_READ | PROT_WRITE) == 0)
      memset(copy, 0, target->size);
    (void)checked_munmap(copy, target->size);
  }
  if (original_made_readable &&
      checked_mprotect(target->start, target->size, target->perms) == -1)
    PLOGE("anonymous memory: restore permissions for %s", target->path);
  return false;
}

bool module_maps_hidden(void) {
  return module_maps_were_hidden;
}

bool hide_module_maps(dev_t self_dev, ino_t self_ino) {
  if (module_maps_were_hidden) return true;

  if (!initialize_page_size()) {
    LOGE("anonymous memory: unsupported kernel page size");
    return false;
  }

  struct stat data_stat;
  dev_t data_dev = self_dev;
  if (stat("/data", &data_stat) == 0) {
    data_dev = data_stat.st_dev;
  } else {
    /* Still hide the injector by inode if /data metadata is not readable. */
    PLOGE("anonymous memory: stat /data; limiting selection to injector identity");
  }

  struct hide_state state = {
    .data_dev = data_dev,
    .self_dev = self_dev,
    .self_ino = self_ino
  };

  if (!collect_maps_snapshot(&state)) {
    LOGE("anonymous memory: failed to collect a complete maps snapshot");
    free_hide_state(&state);
    return false;
  }

  size_t hidden = 0;
  bool complete = true;
  for (size_t i = 0; i < state.count; ++i) {
    if (hide_one_map(&state.targets[i])) {
      hidden++;
    } else {
      complete = false;
    }
  }

  size_t total = state.count;
  free_hide_state(&state);

  if (hide_memfd != -1) {
    (void)fcntl(hide_memfd, F_ADD_SEALS,
                F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE);
    close(hide_memfd);
    hide_memfd = -1;
    hide_memfd_sealed = true;
  }

  /* A complete snapshot is one pass per process, even when policy rejects a VMA. */
  module_maps_were_hidden = true;
  LOGI("anonymous memory: hid %zu/%zu private module mapping(s)", hidden, total);
  return complete;
}