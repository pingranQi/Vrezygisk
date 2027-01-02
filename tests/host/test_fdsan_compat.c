/* tests/host/test_fdsan_compat.c */
#include <assert.h>
#include <stdio.h>

#include "../../loader/src/injector/fdsan_compat.h"

static int current_level = 7;
static int setter_calls;

static int fake_get_error_level(void) {
  return current_level;
}

static void fake_set_error_level(int level) {
  current_level = level;
  setter_calls++;
}

static void test_child_restores_captured_level(void) {
  const struct rz_fdsan_api api = {
    .get_error_level = fake_get_error_level,
    .set_error_level = fake_set_error_level
  };
  struct rz_fdsan_state state = { 0 };

  current_level = 7;
  setter_calls = 0;
  rz_fdsan_capture_state(&state, &api);
  assert(state.captured);
  assert(state.error_level == 7);

  /* Simulate bionic disabling fdsan in the fork child. */
  current_level = 0;
  rz_fdsan_restore_child_state(&state, 0, &api);
  assert(current_level == 7);
  assert(setter_calls == 1);
}

static void test_parent_does_not_change_level(void) {
  const struct rz_fdsan_api api = {
    .get_error_level = fake_get_error_level,
    .set_error_level = fake_set_error_level
  };
  struct rz_fdsan_state state = { 0 };

  current_level = 5;
  setter_calls = 0;
  rz_fdsan_capture_state(&state, &api);

  /* Positive fork result is the parent; parent must not call setter. */
  rz_fdsan_restore_child_state(&state, 1234, &api);
  assert(current_level == 5);
  assert(setter_calls == 0);
}

static void test_partial_api_fails_closed(void) {
  const struct rz_fdsan_api api = {
    .get_error_level = fake_get_error_level,
    .set_error_level = NULL
  };
  struct rz_fdsan_state state = { 0 };

  current_level = 3;
  setter_calls = 0;
  rz_fdsan_capture_state(&state, &api);
  assert(!state.captured);

  current_level = 0;
  rz_fdsan_restore_child_state(&state, 0, &api);
  assert(current_level == 0);
  assert(setter_calls == 0);
}

int main(void) {
  test_child_restores_captured_level();
  test_parent_does_not_change_level();
  test_partial_api_fails_closed();
  puts("fdsan compatibility tests: PASS");
  return 0;
}
