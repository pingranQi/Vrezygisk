/* /data/adb/modules/rezygisk/zygiskd/src/root_impl/magisk_query.h */
#ifndef REZYGISK_MAGISK_QUERY_H
#define REZYGISK_MAGISK_QUERY_H

#include <stdbool.h>
#include <stddef.h>
#include <string.h>

#include "../constants.h"

/*
 * Encode process as an SQLite single-quoted string literal.
 * The destination remains untouched on validation/capacity failure.
 */
static inline bool magisk_build_denylist_query(const char *process,
                                               char *query,
                                               size_t query_capacity) {
  if (process == NULL || query == NULL || query_capacity == 0) return false;

  size_t length = 0;
  size_t escaped_length = 0;
  while (length < PROCESS_NAME_MAX_LEN && process[length] != '\0') {
    escaped_length += process[length] == '\'' ? 2u : 1u;
    ++length;
  }
  if (length == 0 || length >= PROCESS_NAME_MAX_LEN) return false;

  static const char prefix[] = "SELECT 1 FROM denylist WHERE '";
  static const char suffix[] = "' LIKE process || '%' LIMIT 1";
  const size_t prefix_length = sizeof(prefix) - 1;
  const size_t suffix_length = sizeof(suffix) - 1;

  if (prefix_length > query_capacity ||
      escaped_length > query_capacity - prefix_length ||
      suffix_length + 1 > query_capacity - prefix_length - escaped_length) {
    return false;
  }

  size_t out = 0;
  memcpy(query + out, prefix, prefix_length);
  out += prefix_length;

  for (size_t i = 0; i < length; ++i) {
    if (process[i] == '\'') query[out++] = '\'';
    query[out++] = process[i];
  }

  memcpy(query + out, suffix, suffix_length);
  out += suffix_length;
  query[out] = '\0';
  return true;
}

#endif /* REZYGISK_MAGISK_QUERY_H */
