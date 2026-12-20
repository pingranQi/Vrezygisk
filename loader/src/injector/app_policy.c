#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "app_policy.h"
#include "logging.h"

#define RZ_APP_POLICY_FILE "rezygisk_apps.conf"
#define RZ_APP_POLICY_MAX_BYTES (16 * 1024)
#define RZ_APP_POLICY_MAX_PACKAGES 128
#define RZ_APP_POLICY_MAX_NAME 255

static bool valid_package(const char *s) {
  if (!s || !*s) return false;
  size_t len = strnlen(s, RZ_APP_POLICY_MAX_NAME + 1);
  if (len == 0 || len > RZ_APP_POLICY_MAX_NAME) return false;

  bool segment_start = true;
  for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
    /* Package identifiers are ASCII; do not let the process locale widen this. */
    if (*p == '.') {
      if (segment_start) return false;
      segment_start = true;
      continue;
    }
    bool alpha = (*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z');
    bool digit = (*p >= '0' && *p <= '9');
    if (!(alpha || digit || *p == '_')) return false;
    if (segment_start && digit) return false;
    segment_start = false;
  }
  return !segment_start;
}

void rz_app_policy_free(struct rz_app_policy *policy) {
  if (!policy) return;
  for (size_t i = 0; i < policy->count; ++i) free(policy->packages[i]);
  free(policy->packages);
  policy->packages = NULL;
  policy->count = 0;
  policy->mode = RZ_APP_POLICY_ALL;
}

bool rz_app_policy_load(int module_dir_fd, struct rz_app_policy *policy) {
  if (!policy) return false;
  memset(policy, 0, sizeof(*policy));
  policy->mode = RZ_APP_POLICY_ALL;
  if (module_dir_fd < 0) return false;

  /* O_NONBLOCK prevents a malicious FIFO from stalling Zygote before fstat. */
  int fd = openat(module_dir_fd, RZ_APP_POLICY_FILE,
                  O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
  if (fd < 0) {
    if (errno == ENOENT) return true;
    LOGW("Cannot open %s; app policy defaults to allow-all (errno=%d)",
         RZ_APP_POLICY_FILE, errno);
    return false;
  }

  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
      st.st_size < 0 || (uintmax_t)st.st_size > RZ_APP_POLICY_MAX_BYTES) {
    LOGW("App policy is not a bounded regular file; defaults to allow-all");
    close(fd);
    return false;
  }

  char *buffer = malloc(RZ_APP_POLICY_MAX_BYTES + 1);
  if (!buffer) {
    close(fd);
    return false;
  }

  size_t used = 0;
  while (used < RZ_APP_POLICY_MAX_BYTES) {
    ssize_t n = read(fd, buffer + used, RZ_APP_POLICY_MAX_BYTES - used);
    if (n < 0 && errno == EINTR) continue;
    if (n < 0) {
      LOGW("Cannot read app policy (errno=%d)", errno);
      goto invalid;
    }
    if (n == 0) break;
    used += (size_t)n;
  }
  if (used == RZ_APP_POLICY_MAX_BYTES) {
    char extra;
    ssize_t n;
    do { n = read(fd, &extra, 1); } while (n < 0 && errno == EINTR);
    if (n != 0) {
      LOGW("App policy exceeds size limit; defaults to allow-all");
      goto invalid;
    }
  }
  close(fd);
  fd = -1;

  if (memchr(buffer, '\0', used) != NULL) {
    LOGW("App policy contains an embedded NUL; defaults to allow-all");
    goto invalid;
  }
  buffer[used] = '\0';

  bool mode_seen = false;
  char *save = NULL;
  for (char *line = strtok_r(buffer, "\n", &save);
       line; line = strtok_r(NULL, "\n", &save)) {
    size_t len = strlen(line);
    while (len && (line[len - 1] == '\r' ||
                   isspace((unsigned char)line[len - 1])))
      line[--len] = '\0';

    char *start = line;
    while (*start && isspace((unsigned char)*start)) ++start;
    if (!*start || *start == '#') continue;

    if (!strncmp(start, "mode=", 5)) {
      if (mode_seen) {
        LOGW("Duplicate app policy mode; defaults to allow-all");
        goto invalid;
      }
      if (!strcmp(start + 5, "allow")) policy->mode = RZ_APP_POLICY_ALLOW;
      else if (!strcmp(start + 5, "deny")) policy->mode = RZ_APP_POLICY_DENY;
      else {
        LOGW("Invalid app policy mode; defaults to allow-all");
        goto invalid;
      }
      mode_seen = true;
      continue;
    }

    if (!valid_package(start) || policy->count >= RZ_APP_POLICY_MAX_PACKAGES) {
      LOGW("Invalid or excessive package entry in app policy; defaults to allow-all");
      goto invalid;
    }

    char **next = realloc(policy->packages,
                          (policy->count + 1) * sizeof(char *));
    if (!next) goto invalid;
    policy->packages = next;
    policy->packages[policy->count] = strdup(start);
    if (!policy->packages[policy->count]) goto invalid;
    policy->count++;
  }

  free(buffer);
  if (!mode_seen && policy->count) {
    LOGW("App policy has entries but no mode; defaults to allow-all");
    rz_app_policy_free(policy);
    return false;
  }
  if (mode_seen && policy->mode == RZ_APP_POLICY_ALLOW && policy->count == 0)
    LOGW("Empty allow policy matches no applications");
  return true;

invalid:
  if (fd >= 0) close(fd);
  free(buffer);
  rz_app_policy_free(policy);
  return false;
}

bool rz_app_policy_match(const struct rz_app_policy *policy,
                         const char *package_name) {
  if (!policy || policy->mode == RZ_APP_POLICY_ALL) return true;
  if (!package_name || !*package_name)
    return policy->mode != RZ_APP_POLICY_ALLOW;

  bool found = false;
  for (size_t i = 0; i < policy->count; ++i) {
    if (!strcmp(policy->packages[i], package_name)) {
      found = true;
      break;
    }
  }
  return policy->mode == RZ_APP_POLICY_ALLOW ? found : !found;
}
