#include <stdlib.h>
#include <string.h>

#include <errno.h>
#include <limits.h>
#include <unistd.h>

#include "magisk_query.h"

#include "magisk.h"

#include "../utils.h"
#include "common.h"

#define SBIN_MAGISK LP_SELECT("/sbin/magisk32", "/sbin/magisk64")
#define BITLESS_SBIN_MAGISK "/sbin/magisk"
#define DEBUG_RAMDISK_MAGISK LP_SELECT("/debug_ramdisk/magisk32", "/debug_ramdisk/magisk64")
#define BITLESS_DEBUG_RAMDISK_MAGISK "/debug_ramdisk/magisk"

/* INFO: Longest path */
static char path_to_magisk[sizeof(DEBUG_RAMDISK_MAGISK)] = { 0 };

void magisk_get_existence(struct root_impl_state *state) {
  const char *magisk_files[] = {
    SBIN_MAGISK,
    BITLESS_SBIN_MAGISK,
    DEBUG_RAMDISK_MAGISK,
    BITLESS_DEBUG_RAMDISK_MAGISK
  };

  for (size_t i = 0; i < sizeof(magisk_files) / sizeof(magisk_files[0]); i++) {
    if (access(magisk_files[i], F_OK) != 0) continue;

    snprintf(path_to_magisk, sizeof(path_to_magisk), "%s", magisk_files[i]);

    break;
  }

  if (path_to_magisk[0] == '\0') {
    state->state = Inexistent;

    return;
  }

  const char *argv[] = { "magisk", "-V", NULL };

  char magisk_version[32];
  if (!exec_command(magisk_version, sizeof(magisk_version), (const char *)path_to_magisk, argv)) {
    LOGE("Failed to execute magisk binary: %s", strerror(errno));

    state->state = Abnormal;

    return;
  }

  char *ver_end = NULL;
  errno = 0;
  long parsed_ver = strtol(magisk_version, &ver_end, 10);
  if (errno != 0 || ver_end == magisk_version || parsed_ver <= 0 || parsed_ver > INT_MAX) {
    state->state = Abnormal;
  } else if (parsed_ver >= MIN_MAGISK_VERSION) {
    state->state = Supported;
  } else {
    state->state = TooOld;
  }
}

bool magisk_uid_granted_root(uid_t uid) {
  char sqlite_cmd[256];
  int command_len = snprintf(sqlite_cmd, sizeof(sqlite_cmd),
                             "select 1 from policies where uid=%u and policy=2 limit 1",
                             (unsigned int)uid);
  if (command_len < 0 || (size_t)command_len >= sizeof(sqlite_cmd)) {
    LOGE("Magisk root-policy SQL command is too long");
    return false;
  }

  const char *const argv[] = { "magisk", "--sqlite", sqlite_cmd, NULL };

  char result[32];
  if (!exec_command(result, sizeof(result), (const char *)path_to_magisk, argv)) {
    LOGE("Failed to execute Magisk root-policy query: %s", strerror(errno));
    return false;
  }

  return result[0] != '\0';
}

bool magisk_uid_should_umount(const char *const process) {
  char sqlite_cmd[64 + (PROCESS_NAME_MAX_LEN * 2)];
  if (!magisk_build_denylist_query(process, sqlite_cmd, sizeof(sqlite_cmd))) {
    LOGW("Invalid or oversized process name; skipping Magisk DenyList query");
    return false;
  }

  const char *const argv[] = { "magisk", "--sqlite", sqlite_cmd, NULL };

  char result[sizeof("1=1")];
  if (!exec_command(result, sizeof(result), (const char *)path_to_magisk, argv)) {
    LOGE("Failed to execute Magisk DenyList query: %s", strerror(errno));
    return false;
  }

  return result[0] != '\0';
}

static bool valid_manager_package(const char *package_name) {
  if (package_name == NULL || package_name[0] == '\0') return false;

  bool segment_start = true;
  bool has_separator = false;
  size_t length = 0;
  for (const unsigned char *p = (const unsigned char *)package_name;
       *p != '\0'; ++p) {
    if (++length >= NAME_MAX) return false;

    if (*p == '.') {
      if (segment_start) return false;
      segment_start = true;
      has_separator = true;
      continue;
    }

    bool alpha = (*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z');
    bool digit = (*p >= '0' && *p <= '9');
    if (!(alpha || digit || *p == '_')) return false;
    if (segment_start && !alpha) return false;
    segment_start = false;
  }

  return has_separator && !segment_start;
}

static enum uid_manager_state manager_uid_matches_package(uid_t uid,
                                                            const char *package_name) {
  if (!valid_manager_package(package_name)) return UID_MANAGER_UNKNOWN;

  uid_t manager_uid = uid_from_pkg(package_name);
  if (manager_uid == 0) return UID_MANAGER_UNKNOWN;

  return manager_uid == APP_ID(uid) ? UID_MANAGER_YES : UID_MANAGER_NO;
}

enum uid_manager_state magisk_uid_is_manager(uid_t uid) {
  const char *const argv[] = {
    "magisk", "--sqlite",
    "select value from strings where key=\"requester\" limit 1",
    NULL
  };

  char output[128] = { 0 };
  if (!exec_command(output, sizeof(output), (const char *)path_to_magisk, argv)) {
    LOGE("Failed to execute Magisk Manager requester query: %s", strerror(errno));
    return UID_MANAGER_UNKNOWN;
  }

  /* The DB result must have the expected key prefix before it becomes a path. */
  static const char requester_prefix[] = "value=";
  if (strncmp(output, requester_prefix, sizeof(requester_prefix) - 1) == 0) {
    const char *requester = output + sizeof(requester_prefix) - 1;
    enum uid_manager_state result = manager_uid_matches_package(uid, requester);
    if (result != UID_MANAGER_UNKNOWN) {
      LOGD("Magisk requester package %s resolved to manager state %d",
           requester, result);
      return result;
    }
  }

  /* Fallback for Magisk forks whose requester row is absent or stale. */
  static const char *const known_manager_packages[] = {
    "com.topjohnwu.magisk",
    "io.github.vvb2060.magisk",
    "io.github.seyud.weave"
  };
  bool found_known_manager = false;
  for (size_t i = 0;
       i < sizeof(known_manager_packages) / sizeof(known_manager_packages[0]);
       ++i) {
    enum uid_manager_state result =
        manager_uid_matches_package(uid, known_manager_packages[i]);
    if (result == UID_MANAGER_YES) {
      LOGI("Detected Magisk Manager package: %s (uid=%u)",
           known_manager_packages[i], (unsigned int)uid);
      return UID_MANAGER_YES;
    }
    if (result == UID_MANAGER_NO) found_known_manager = true;
  }

  if (found_known_manager) return UID_MANAGER_NO;
  LOGW("Unable to resolve the Magisk Manager UID; leaving it unclassified");
  return UID_MANAGER_UNKNOWN;
}
