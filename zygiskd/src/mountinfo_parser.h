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
  if (len == 0 || (out != NULL && (cap == 0 || len >= cap))) return false;

  if (out != NULL) {
    memcpy(out, start, len);
    out[len] = '\0';
  }
  *cursor = p;
  return true;
}

static inline bool mountinfo_parse_uint(const char *token, unsigned int *value) {
  if (token == NULL || value == NULL || token[0] == '\0') return false;

  unsigned int parsed = 0;
  for (const char *p = token; *p != '\0'; p++) {
    if (*p < '0' || *p > '9') return false;
    unsigned int digit = (unsigned int)(*p - '0');
    if (parsed > (UINT_MAX - digit) / 10u) return false;
    parsed = parsed * 10u + digit;
  }
  *value = parsed;
  return true;
}

static inline bool mountinfo_valid_device(const char *token) {
  if (token == NULL) return false;
  const char *colon = strchr(token, ':');
  if (colon == NULL || colon == token || colon[1] == '\0' ||
      strchr(colon + 1, ':') != NULL) return false;

  char major_token[32];
  size_t major_len = (size_t)(colon - token);
  if (major_len >= sizeof(major_token)) return false;
  memcpy(major_token, token, major_len);
  major_token[major_len] = '\0';

  unsigned int major_number = 0, minor_number = 0;
  return mountinfo_parse_uint(major_token, &major_number) &&
         mountinfo_parse_uint(colon + 1, &minor_number);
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
  char token[64];
  while (*p == ' ' || *p == '\t') p++;
  if (!mountinfo_next_token(&p, token, sizeof(token))) return false;

  unsigned int parsed_id = 0;
  if (!mountinfo_parse_uint(token, &parsed_id)) return false;

  unsigned int parent_id = 0;
  if (!mountinfo_next_token(&p, token, sizeof(token)) ||
      !mountinfo_parse_uint(token, &parent_id)) return false;

  if (!mountinfo_next_token(&p, token, sizeof(token)) ||
      !mountinfo_valid_device(token)) return false;

  /* Keep root and mountpoint; optional fields are intentionally ignored. */
  if (!mountinfo_next_token(&p, root, root_cap) ||
      !mountinfo_next_token(&p, target, target_cap) ||
      !mountinfo_next_token(&p, NULL, 0)) return false; /* mount options */

  const char *post = separator + 3;
  if (!mountinfo_next_token(&post, type, type_cap) ||
      !mountinfo_next_token(&post, source, source_cap)) return false;

  mountinfo_unescape_octal(root);
  mountinfo_unescape_octal(target);
  mountinfo_unescape_octal(source);
  *id = parsed_id;
  (void)parent_id;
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
