#ifndef COMMON_H
#define COMMON_H

#include <stdint.h>

#include <sys/types.h>

#include "../constants.h"

enum root_impls {
  None,
  Multiple,
  KernelSU,
  APatch,
  Magisk
};

struct root_impl_state {
  enum RootImplState state;
  uint8_t variant;
};

struct root_impl {
  enum root_impls impl;
  uint8_t variant;
};

/* Three states prevent backend query failures from being treated as a denylist NO. */
enum uid_manager_state {
  UID_MANAGER_NO = 0,
  UID_MANAGER_YES = 1,
  UID_MANAGER_UNKNOWN = 2
};

#define LONGEST_ROOT_IMPL_NAME sizeof("KernelSU Next")

void root_impls_setup(void);

void get_impl(struct root_impl *uimpl);

bool uid_granted_root(uid_t uid);

bool uid_should_umount(uid_t uid, const char *const process);

uid_t uid_from_pkg(const char *restrict pkg);

enum uid_manager_state uid_is_manager(uid_t uid);

void root_impl_cleanup(void);

#endif /* COMMON_H */
