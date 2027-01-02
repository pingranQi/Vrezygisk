/* tests/host/test_tracee_tracker.c */
#include <assert.h>
#include <errno.h>
#include <stdio.h>

#include "../../loader/src/ptracer/tracee_tracker.h"

static void test_init_and_invalid_inputs(void) {
  struct tracee_tracker tracker;
  tracee_tracker_init(&tracker);
  assert(tracker.pids == NULL);
  assert(tracker.count == 0);
  assert(tracker.capacity == 0);
  assert(!tracee_tracker_add(&tracker, 0));
  assert(errno == EINVAL);
  assert(!tracee_tracker_contains(NULL, 1));
  tracee_tracker_destroy(&tracker);
}

static void test_add_contains_duplicate_and_remove(void) {
  struct tracee_tracker tracker;
  tracee_tracker_init(&tracker);

  assert(tracee_tracker_add(&tracker, 101));
  assert(tracee_tracker_add(&tracker, 202));
  assert(tracee_tracker_add(&tracker, 101));
  assert(tracker.count == 2);
  assert(tracee_tracker_contains(&tracker, 101));
  assert(tracee_tracker_contains(&tracker, 202));
  assert(!tracee_tracker_contains(&tracker, 303));

  assert(tracee_tracker_remove(&tracker, 101));
  assert(!tracee_tracker_contains(&tracker, 101));
  assert(tracee_tracker_contains(&tracker, 202));
  assert(tracker.count == 1);

  errno = 0;
  assert(!tracee_tracker_remove(&tracker, 101));
  assert(errno == ENOENT);
  tracee_tracker_destroy(&tracker);
}

static void test_growth_and_swap_remove(void) {
  struct tracee_tracker tracker;
  tracee_tracker_init(&tracker);

  for (pid_t pid = 1000; pid < 1100; ++pid)
    assert(tracee_tracker_add(&tracker, pid));

  assert(tracker.count == 100);
  assert(tracker.capacity >= tracker.count);
  for (pid_t pid = 1000; pid < 1100; ++pid)
    assert(tracee_tracker_contains(&tracker, pid));

  assert(tracee_tracker_remove(&tracker, 1040));
  assert(tracee_tracker_remove(&tracker, 1099));
  assert(tracker.count == 98);
  assert(!tracee_tracker_contains(&tracker, 1040));
  assert(!tracee_tracker_contains(&tracker, 1099));

  tracee_tracker_destroy(&tracker);
  assert(tracker.pids == NULL);
  assert(tracker.count == 0);
  assert(tracker.capacity == 0);
}

int main(void) {
  test_init_and_invalid_inputs();
  test_add_contains_duplicate_and_remove();
  test_growth_and_swap_remove();
  puts("tracee tracker tests: PASS");
  return 0;
}
