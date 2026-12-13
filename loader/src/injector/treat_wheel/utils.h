#ifndef UTILS_H
#define UTILS_H

#include <stdbool.h>

#include <stdint.h>
#include <sys/types.h>
#include <time.h>

#include "daemon.h"
#include "logging.h"

struct mountinfo {
  unsigned int id;
  unsigned int parent;
  dev_t device;
  char *root;
  char *target;
  char *vfs_option;
  struct {
    unsigned int shared;
    unsigned int master;
    unsigned int propagate_from;
  } optional;
  char *type;
  char *source;
  char *fs_option;
};

struct mountsinfo {
  struct mountinfo *mounts;
  size_t size;
};

bool str_starts_with(const char *str, const char *needle);

bool str_ends_with(const char *str, const char *needle);

bool str_equal(const char *str1, const char *str2);

struct mountsinfo *parse_mountinfo(const char *filename);

void free_mountsinfo(struct mountsinfo *mounts);

bool switch_mount_namespace(pid_t pid);

ssize_t write_fd(int fd, int sendfd);

int read_fd(int fd);

ssize_t write_loop(int fd, const void *buf, size_t count);

ssize_t read_loop(int fd, void *buf, size_t count);

#define write_func_def(type)              \
  ssize_t write_## type(int fd, type val)

#define read_func_def(type)               \
  ssize_t read_## type(int fd, type *val)

write_func_def(size_t);
read_func_def(size_t);

write_func_def(uint32_t);
read_func_def(uint32_t);

write_func_def(uint8_t);
read_func_def(uint8_t);

time_t mono_sec_now(void);

#ifdef IS_ZYGISK_LIB
  bool update_mnt_ns(enum mount_namespace_state mns_state);
#endif

#endif /* UTILS_H */
