#include <stdio.h>

#include "../../loader/src/ptracer/zygote_targets.h"

static int failures;

#define CHECK(expr) do { \
  if (!(expr)) { \
    fprintf(stderr, "FAIL:%d: %s\n", __LINE__, #expr); \
    failures++; \
  } \
} while (0)

int main(void) {
  CHECK(zygote_program_is_primary(VREZYGISK_PRIMARY_ZYGOTE_HOST));
  CHECK(!zygote_program_is_primary("/system/bin/app_process"));
  CHECK(!zygote_program_is_primary("/system/bin/app_process32"));
  CHECK(!zygote_program_is_primary("/system/bin/app_process64 "));
  CHECK(!zygote_program_is_primary("app_process64"));
  CHECK(!zygote_program_is_primary(""));
  CHECK(!zygote_program_is_primary(NULL));

  if (failures != 0) {
    fprintf(stderr, "%d zygote target checks failed\n", failures);
    return 1;
  }
  puts("zygote target tests: PASS");
  return 0;
}
