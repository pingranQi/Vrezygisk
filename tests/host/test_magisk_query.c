/* /data/adb/modules/rezygisk/tests/host/test_magisk_query.c */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "root_impl/magisk_query.h"

static void test_plain_process_name(void) {
  char query[512];
  assert(magisk_build_denylist_query("com.example.app", query, sizeof(query)));
  assert(strcmp(query,
      "SELECT 1 FROM denylist WHERE 'com.example.app' LIKE process || '%' LIMIT 1") == 0);
}

static void test_single_quote_is_escaped(void) {
  char query[512];
  assert(magisk_build_denylist_query("com.example.o' OR 1=1 --",
                                     query, sizeof(query)));
  assert(strcmp(query,
      "SELECT 1 FROM denylist WHERE 'com.example.o'' OR 1=1 --' LIKE process || '%' LIMIT 1") == 0);
}

static void test_invalid_and_oversized_names_are_rejected(void) {
  char query[512];
  char oversized[PROCESS_NAME_MAX_LEN + 1];
  memset(oversized, 'a', PROCESS_NAME_MAX_LEN);
  oversized[PROCESS_NAME_MAX_LEN] = '\0';

  assert(!magisk_build_denylist_query(NULL, query, sizeof(query)));
  assert(!magisk_build_denylist_query("", query, sizeof(query)));
  assert(!magisk_build_denylist_query(oversized, query, sizeof(query)));
}

static void test_capacity_failure_does_not_modify_destination(void) {
  char query[4] = "old";
  assert(!magisk_build_denylist_query("com.example.app", query, sizeof(query)));
  assert(strcmp(query, "old") == 0);
}

int main(void) {
  test_plain_process_name();
  test_single_quote_is_escaped();
  test_invalid_and_oversized_names_are_rejected();
  test_capacity_failure_does_not_modify_destination();
  puts("test_magisk_query: all tests passed");
  return 0;
}
