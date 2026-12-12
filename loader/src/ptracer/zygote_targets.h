#ifndef VREZYGISK_ZYGOTE_TARGETS_H
#define VREZYGISK_ZYGOTE_TARGETS_H

#include <stdbool.h>
#include <string.h>

/* Keep the monitor's current target policy explicit and host-testable. */
#define VREZYGISK_PRIMARY_ZYGOTE_HOST "/system/bin/app_process64"

static inline bool zygote_program_is_primary(const char *program) {
  return program != NULL &&
         strcmp(program, VREZYGISK_PRIMARY_ZYGOTE_HOST) == 0;
}

#endif /* VREZYGISK_ZYGOTE_TARGETS_H */
