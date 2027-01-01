#ifndef VREZYGISK_ZN_RUNTIME_H
#define VREZYGISK_ZN_RUNTIME_H

#include <stdbool.h>
#include <stddef.h>

#include "zygisk_next_api.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ZN_MODULES_MAX_FILE_SIZE (16U * 1024U)
#define ZN_MODULES_MAX_ENTRIES 64U
#define ZN_TARGET_MAX_LEN 256U
#define ZN_LIB_PATH_MAX_LEN 256U
#define ZN_HYOS_MAX_MODULES 32U

enum zn_match_type {
  ZN_MATCH_NONE = 0,
  ZN_MATCH_PATH = 1,
  ZN_MATCH_NAME = 2,
};

struct zn_module_entry {
  enum zn_match_type match_type;
  char target[ZN_TARGET_MAX_LEN];
  char lib_path[ZN_LIB_PATH_MAX_LEN];
};

struct zn_module_list {
  size_t count;
  struct zn_module_entry entries[ZN_MODULES_MAX_ENTRIES];
};

/* Parse zn_modules.txt contents from memory with strict bounds and path checks.
 * Returns true on success (0..ZN_MODULES_MAX_ENTRIES valid rules).
 * On invalid input, embedded NUL, size > ZN_MODULES_MAX_FILE_SIZE, traversal,
 * or entry overflow, resets out to empty and returns false. */
bool zn_parse_modules_buf(const char *buf, size_t len, struct zn_module_list *out);

/* Read and parse zn_modules.txt from a file descriptor (regular file only).
 * Returns false on missing/unreadable/oversized/non-regular/invalid files. */
bool zn_parse_modules_fd(int fd, struct zn_module_list *out);

/* Check whether an entry matches the given process path and/or short name. */
bool zn_entry_matches(const struct zn_module_entry *entry,
                      const char *proc_path,
                      const char *proc_name);

/* HyperOS Runtime API v1 registry (copies module structs on registration). */
struct zn_hyos_state {
  bool active;
  size_t count;
  struct ZygiskNextHyosModule modules[ZN_HYOS_MAX_MODULES];
  struct ZygiskNextRuntime runtime;
};

void zn_hyos_init(struct zn_hyos_state *state, bool active,
                  int (*register_fn)(const void *module));
void zn_hyos_reset(struct zn_hyos_state *state);
int zn_hyos_register_module(struct zn_hyos_state *state, const void *module);
const struct ZygiskNextRuntime *zn_hyos_get_runtime(const struct zn_hyos_state *state);
size_t zn_hyos_dispatch_app_specialized(const struct zn_hyos_state *state,
                                        const struct ZnHyosAppSpecializeArgs *args);

/* Initialize a ZygiskNextAPI table from a caller-provided backend, keeping
 * missing hooks fail-closed (ZN_FAILED / NULL / -1). */
void zn_api_init(struct ZygiskNextAPI *api,
                 const struct ZygiskNextAPI *backend);

#ifdef __cplusplus
}
#endif

#endif /* VREZYGISK_ZN_RUNTIME_H */
