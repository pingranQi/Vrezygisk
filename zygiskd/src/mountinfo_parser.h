#ifndef MOUNTINFO_PARSER_H
#define MOUNTINFO_PARSER_H

#include <stdbool.h>
#include <limits.h>
#include <stddef.h>
#include <string.h>

/* Adapted from VexZygisk root_mounts.h (AGPL-3.0-only). */
/* Decode the kernel's octal escaping for mountinfo path/source fields. */
static inline void mountinfo_unescape_octal(char *s) {
  char *dst = s;
  for (const char *src = s; *src != '\0'; src++) {
    if (src[0] == '\\' &&
        src[1] >= '0' && src[1] <= '3' &&
        src[2] >= '0' && src[2] <= '7' &&
        src[3] >= '0' && src[3] <= '7') {
      unsigned int val = (unsigned int)(src[1] - '0') * 64u +
                         (unsigned int)(src[2] - '0') * 8u +
                         (unsigned int)(src[3] - '0');
      *dst++ = (char)val;
      src += 3;
    } else {
      *dst++ = *src;
    }
  }
  *dst = '\0';
}

static inline bool mountinfo_next_token(const char **cursor, char *out, size_t cap) {
  const char *p = *cursor;
  while (*p == ' ' || *p == '\t') p++;
  if (*p == '\0') return false;

  const char *start = p;
  while (*p != '\0' && *p != ' ' && *p != '\t') p++;
  size_t len = (size_t)(p - start);
  if (len == 0 || (out != NULL && len >= cap)) return false;

  if (out != NULL) {
    memcpy(out, start, len);
    out[len] = '\0';
  }
  *cursor = p;
  return true;
}

/*
 * Parse optional mountinfo fields (field 7 through " - ").
 * A remaining shared: tag means detach can propagate to peer mounts.
 */
static inline bool mountinfo_parse_propagation(const char *line,
                                                bool *shared,
                                                bool *master,
                                                bool *unbindable) {
  if (line == NULL || shared == NULL || master == NULL || unbindable == NULL)
    return false;

  const char *separator = strstr(line, " - ");
  if (separator == NULL) return false;

  const char *p = line;
  char token[128];
  /* id, parent, major:minor, root, mountpoint, mount options */
  for (size_t i = 0; i < 6; ++i) {
    /* Skip potentially long root/mountpoint tokens without a small buffer. */
    if (!mountinfo_next_token(&p, NULL, 0)) return false;
  }

  *shared = false;
  *master = false;
  *unbindable = false;

  while (p < separator) {
    if (!mountinfo_next_token(&p, token, sizeof(token))) break;
    if (p > separator) return false;
    if (strncmp(token, "shared:", sizeof("shared:") - 1) == 0)
      *shared = true;
    else if (strncmp(token, "master:", sizeof("master:") - 1) == 0)
      *master = true;
    else if (strcmp(token, "unbindable") == 0)
      *unbindable = true;
  }
  return true;
}

/* Parse: id parent major:minor root target options ... - fstype source superopts. */
static inline bool mountinfo_split_line(char *line, unsigned int *id,
                                        char *root, size_t root_cap,
                                        char *target, size_t target_cap,
                                        char *type, size_t type_cap,
                                        char *source, size_t source_cap) {
  if (line == NULL || id == NULL || root == NULL || target == NULL ||
      type == NULL || source == NULL) return false;

  char *separator = strstr(line, " - ");
  if (separator == NULL) return false;
  *separator = '\0';

  const char *p = line;
  while (*p == ' ' || *p == '\t') p++;
  if (*p < '0' || *p > '9') return false;

  unsigned int parsed_id = 0;
  for (; *p >= '0' && *p <= '9'; p++) {
    unsigned int digit = (unsigned int)(*p - '0');
    if (parsed_id > (UINT_MAX - digit) / 10u) return false;
    parsed_id = parsed_id * 10u + digit;
  }
  if (*p != ' ' && *p != '\t') return false;

  if (!mountinfo_next_token(&p, NULL, 0) ||
      !mountinfo_next_token(&p, NULL, 0) ||
      !mountinfo_next_token(&p, root, root_cap) ||
      !mountinfo_next_token(&p, target, target_cap)) return false;

  const char *post = separator + 3;
  if (!mountinfo_next_token(&post, type, type_cap) ||
      !mountinfo_next_token(&post, source, source_cap)) return false;

  mountinfo_unescape_octal(root);
  mountinfo_unescape_octal(target);
  mountinfo_unescape_octal(source);
  *id = parsed_id;
  return true;
}

/* Exact path or descendant only; avoids matching sibling prefixes. */
static inline bool mountinfo_path_at_or_under(const char *path, const char *prefix) {
  if (path == NULL || prefix == NULL) return false;
  size_t len = strlen(prefix);
  return strncmp(path, prefix, len) == 0 &&
         (path[len] == '\0' || path[len] == '/');
}

#endif /* MOUNTINFO_PARSER_H */
