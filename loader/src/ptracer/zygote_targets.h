#ifndef VREZYGISK_ZYGOTE_TARGETS_H
#define VREZYGISK_ZYGOTE_TARGETS_H

#include <stdbool.h>
#include <string.h>

/* Keep the monitor's target policy explicit and host-testable. */
#define VREZYGISK_PRIMARY_ZYGOTE_HOST "/system/bin/app_process64"
#define VREZYGISK_HYOS_SPAWNER_HOST "/system_ext/bin/hyos_spawner"

enum zygote_runtime_kind {
  ZYGOTE_RUNTIME_UNKNOWN = 0,
  ZYGOTE_RUNTIME_PRIMARY = 1,
  ZYGOTE_RUNTIME_HYOS_SPAWNER = 2,
};

static inline bool zygote_program_is_primary(const char *program) {
  return program != NULL &&
         strcmp(program, VREZYGISK_PRIMARY_ZYGOTE_HOST) == 0;
}

static inline bool zygote_program_is_hyos_spawner(const char *program) {
  return program != NULL &&
         strcmp(program, VREZYGISK_HYOS_SPAWNER_HOST) == 0;
}

static inline enum zygote_runtime_kind zygote_program_runtime_kind(const char *program) {
  if (zygote_program_is_primary(program)) return ZYGOTE_RUNTIME_PRIMARY;
  if (zygote_program_is_hyos_spawner(program)) return ZYGOTE_RUNTIME_HYOS_SPAWNER;
  return ZYGOTE_RUNTIME_UNKNOWN;
}

static inline bool zygote_program_is_monitored(const char *program) {
  return zygote_program_runtime_kind(program) != ZYGOTE_RUNTIME_UNKNOWN;
}

#endif /* VREZYGISK_ZYGOTE_TARGETS_H */
