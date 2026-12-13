#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <limits.h>

#include <sys/stat.h>
#include <unistd.h>

#include "../utils.h"
#include "common.h"

#include "apatch.h"

void apatch_get_existence(struct root_impl_state *state) {
  if (access("/data/adb/ap/bin/apd", F_OK) != 0) {
    state->state = Inexistent;

    return;
  }

  const char *PATH = getenv("PATH");
  if (PATH == NULL) {
    LOGE("Failed to get PATH environment variable");

    state->state = Inexistent;

    return;
  }

  if (strstr(PATH, "/data/adb/ap/bin") == NULL) {
    LOGE("APatch's APD binary is not in PATH");

    state->state = Inexistent;

    return;
  }

  char apatch_version[32];
  const char *const argv[] = { "apd", "-V", NULL };

  if (!exec_command(apatch_version, sizeof(apatch_version), "/data/adb/ap/bin/apd", argv)) {
    LOGE("Failed to execute apd binary: %s", strerror(errno));

    state->state = Inexistent;

    return;
  }

  static const char version_prefix[] = "apd ";
  if (strncmp(apatch_version, version_prefix, sizeof(version_prefix) - 1) != 0) {
    LOGE("Unexpected APatch version output: %s", apatch_version);
    state->state = Abnormal;
    return;
  }

  const char *version_text = apatch_version + sizeof(version_prefix) - 1;
  char *version_end = NULL;
  errno = 0;
  long parsed_version = strtol(version_text, &version_end, 10);
  if (errno != 0 || version_end == version_text || *version_end != '\0' ||
      parsed_version < 1 || parsed_version > INT_MAX) {
    LOGE("Invalid APatch version output: %s", apatch_version);
    state->state = Abnormal;
    return;
  }

  int version = (int)parsed_version;
  if (version >= MIN_APATCH_VERSION && version <= 999999) state->state = Supported;
  else if (version < MIN_APATCH_VERSION) state->state = TooOld;
  else state->state = Abnormal;
}

struct package_config {
  char *process;
  uid_t uid;
  bool root_granted;
  bool umount_needed;
};

struct packages_config {
  struct package_config *configs;
  size_t size;
};

void _apatch_free_package_config(struct packages_config *restrict config) {
  for (size_t i = 0; i < config->size; i++) {
    free(config->configs[i].process);
  }

  free(config->configs);
}

/* WARNING: Dynamic memory based */
bool _apatch_get_package_config(struct packages_config *restrict config) {
  config->configs = NULL;
  config->size = 0;

  FILE *fp = fopen("/data/adb/ap/package_config", "r");
  if (fp == NULL) {
    LOGE("Failed to open APatch's package_config: %s", strerror(errno));

    return false;
  }

  char line[1024];
  /* INFO: Skip the CSV header */
  if (fgets(line, sizeof(line), fp) == NULL) {
    LOGE("Failed to read APatch's package_config header: %s", strerror(errno));

    fclose(fp);

    return false;
  }

  while (fgets(line, sizeof(line), fp) != NULL) {
    if (config->size >= SIZE_MAX / sizeof(struct package_config)) {
      LOGE("APatch package_config entry count overflow");
      _apatch_free_package_config(config);
      fclose(fp);
      errno = EOVERFLOW;
      return false;
    }

    struct package_config *tmp_configs = realloc(config->configs, (config->size + 1) * sizeof(struct package_config));
    if (tmp_configs == NULL) {
      LOGE("Failed to realloc APatch config struct: %s", strerror(errno));

      _apatch_free_package_config(config);
      fclose(fp);

      return false;
    }
    config->configs = tmp_configs;

    char *save_ptr = NULL;
    const char *process_str = strtok_r(line, ",", &save_ptr);
    if (process_str == NULL) continue;

    const char *exclude_str = strtok_r(NULL, ",", &save_ptr);
    if (exclude_str == NULL) continue;

    const char *allow_str = strtok_r(NULL, ",", &save_ptr);
    if (allow_str == NULL) continue;

    const char *uid_str = strtok_r(NULL, ",", &save_ptr);
    if (uid_str == NULL || uid_str[0] < '0' || uid_str[0] > '9') continue;

    char *uid_end = NULL;
    errno = 0;
    unsigned long parsed_uid = strtoul(uid_str, &uid_end, 10);
    while (uid_end != NULL && (*uid_end == ' ' || *uid_end == '\t' ||
                               *uid_end == '\r' || *uid_end == '\n'))
      uid_end++;
    if (errno != 0 || uid_end == uid_str || uid_end == NULL ||
        *uid_end != '\0' || parsed_uid > UINT_MAX) {
      LOGW("Skipping APatch package_config row with invalid UID");
      continue;
    }

    config->configs[config->size].process = strdup(process_str);
    if (config->configs[config->size].process == NULL) {
      LOGE("Failed to strdup for the process \"%s\": %s", process_str, strerror(errno));

      _apatch_free_package_config(config);
      fclose(fp);

      return false;
    }
    config->configs[config->size].uid = (uid_t)parsed_uid;
    config->configs[config->size].root_granted = strcmp(allow_str, "1") == 0;
    config->configs[config->size].umount_needed = strcmp(exclude_str, "1") == 0;

    config->size++;
  }

  bool read_failed = ferror(fp);
  int read_errno = errno;
  fclose(fp);
  if (read_failed) {
    errno = read_errno;
    LOGE("Failed reading APatch package_config: %s", strerror(errno));
    _apatch_free_package_config(config);
    return false;
  }

  return true;
}

bool apatch_uid_granted_root(uid_t uid) {
  struct packages_config config;
  if (!_apatch_get_package_config(&config)) return false;

  for (size_t i = 0; i < config.size; i++) {
    if (config.configs[i].uid != APP_ID(uid)) continue;

    /* INFO: This allow us to copy the information to avoid use-after-free */
    bool root_granted = config.configs[i].root_granted;

    _apatch_free_package_config(&config);

    return root_granted;
  }

  _apatch_free_package_config(&config);

  return false;
}

bool apatch_uid_should_umount(uid_t uid, const char *const process) {
  struct packages_config config;
  if (!_apatch_get_package_config(&config)) return false;

  for (size_t i = 0; i < config.size; i++) {
    if (config.configs[i].uid != APP_ID(uid)) continue;

    /* INFO: This allow us to copy the information to avoid use-after-free */
    bool umount_needed = config.configs[i].umount_needed;

    _apatch_free_package_config(&config);

    return umount_needed;
  }

  /* INFO: Isolated services have different UIDs than the main app, and
             while libzygisk.so has code to send the UID of the app related
             to the isolated service, we add this so that in case it fails,
             this should avoid it pass through as Mounted.
  */
  if (IS_ISOLATED_SERVICE(uid)) {
    if (process == NULL) {
      _apatch_free_package_config(&config);
      return false;
    }

    size_t targeted_process_length = strlen(process);

    for (size_t i = 0; i < config.size; i++) {
      size_t config_process_length = strlen(config.configs[i].process);

      /* An isolated process may extend its package process with a suffix. */
      if (targeted_process_length < config_process_length ||
          strncmp(config.configs[i].process, process, config_process_length) != 0)
        continue;

      /* INFO: This allow us to copy the information to avoid use-after-free */
      bool umount_needed = config.configs[i].umount_needed;

      _apatch_free_package_config(&config);

      return umount_needed;
    }
  }

  _apatch_free_package_config(&config);

  return false;
}

enum uid_manager_state apatch_uid_is_manager(uid_t uid) {
  uid_t manager_uid = uid_from_pkg("me.bmax.apatch");
  if (!manager_uid) manager_uid = uid_from_pkg("me.yuki.folk");
  if (!manager_uid) {
    LOGE("Failed to retrieve APatch manager UID");
    return UID_MANAGER_UNKNOWN;
  }

  return manager_uid == APP_ID(uid) ? UID_MANAGER_YES : UID_MANAGER_NO;
}
