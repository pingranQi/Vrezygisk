#ifndef APATCH_H
#define APATCH_H

#include "common.h"

void apatch_get_existence(struct root_impl_state *state);

bool apatch_uid_granted_root(uid_t uid);

bool apatch_uid_should_umount(uid_t uid, const char *const process);

enum uid_manager_state apatch_uid_is_manager(uid_t uid);

#endif
