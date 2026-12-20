#ifndef APP_POLICY_H
#define APP_POLICY_H

#include <stdbool.h>
#include <stddef.h>

enum rz_app_policy_mode {
  RZ_APP_POLICY_ALL = 0,
  RZ_APP_POLICY_ALLOW,
  RZ_APP_POLICY_DENY
};

struct rz_app_policy {
  enum rz_app_policy_mode mode;
  char **packages;
  size_t count;
};

/* Reads rezygisk_apps.conf relative to a module directory fd. Missing file = allow all. */
bool rz_app_policy_load(int module_dir_fd, struct rz_app_policy *policy);
bool rz_app_policy_match(const struct rz_app_policy *policy, const char *package_name);
void rz_app_policy_free(struct rz_app_policy *policy);

#endif
