/* loader/src/injector/fdsan_compat.h */
#ifndef VREZYGISK_FDSAN_COMPAT_H
#define VREZYGISK_FDSAN_COMPAT_H

#include <stdbool.h>
#include <stddef.h>

typedef int (*rz_fdsan_get_error_level_fn)(void);
typedef void (*rz_fdsan_set_error_level_fn)(int error_level);

struct rz_fdsan_api {
  rz_fdsan_get_error_level_fn get_error_level;
  rz_fdsan_set_error_level_fn set_error_level;
};

struct rz_fdsan_state {
  int error_level;
  bool captured;
};

/* Capture before fork while still in the original Zygote process. */
static inline void rz_fdsan_capture_state(
    struct rz_fdsan_state *state, const struct rz_fdsan_api *api) {
  if (state == NULL) return;

  state->error_level = 0;
  state->captured = false;
  if (api == NULL || api->get_error_level == NULL ||
      api->set_error_level == NULL) {
    return;
  }

  state->error_level = api->get_error_level();
  state->captured = true;
}

/* Only the child needs the Zygote setting restored after bionic fork(). */
static inline void rz_fdsan_restore_child_state(
    const struct rz_fdsan_state *state, int fork_result,
    const struct rz_fdsan_api *api) {
  if (fork_result != 0 || state == NULL || !state->captured ||
      api == NULL || api->set_error_level == NULL) {
    return;
  }

  api->set_error_level(state->error_level);
}

#endif /* VREZYGISK_FDSAN_COMPAT_H */
