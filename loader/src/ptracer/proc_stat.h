#ifndef VREZYGISK_PROC_STAT_H
#define VREZYGISK_PROC_STAT_H

#include <stdbool.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

struct monitor_proc_stat {
  pid_t parent;
  unsigned long long starttime;
};

/*
 * Parse PPid (field 4) and starttime (field 22) from one proc stat record.
 * comm is enclosed in parentheses and may itself contain spaces or ')'.
 * The caller owns the mutable buffer; parsing starts after its final ')'.
 */
static inline bool monitor_parse_proc_stat(char *line,
                                           struct monitor_proc_stat *result) {
  if (line == NULL || result == NULL) return false;

  char *right_paren = strrchr(line, ')');
  if (right_paren == NULL) return false;

  char *saveptr = NULL;
  char *token = strtok_r(right_paren + 1, " \t\n", &saveptr);
  long parent = -1;
  unsigned long long starttime = 0;

  /* Token 0 is field 3 (state); field 22 is token 19. */
  for (int field = 3; field <= 22; ++field) {
    if (token == NULL) return false;

    if (field == 4) {
      char *parse_end = NULL;
      if (token[0] < '0' || token[0] > '9') return false;
      errno = 0;
      parent = strtol(token, &parse_end, 10);
      if (errno != 0 || parse_end == token || *parse_end != '\0' ||
          parent < 0 || parent > INT_MAX) return false;
    } else if (field == 22) {
      char *parse_end = NULL;
      if (token[0] < '0' || token[0] > '9') return false;
      errno = 0;
      starttime = strtoull(token, &parse_end, 10);
      if (errno != 0 || parse_end == token || *parse_end != '\0') return false;
    }

    token = strtok_r(NULL, " \t\n", &saveptr);
  }

  result->parent = (pid_t)parent;
  result->starttime = starttime;
  return true;
}

#endif /* VREZYGISK_PROC_STAT_H */
