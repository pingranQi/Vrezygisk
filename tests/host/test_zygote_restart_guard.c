#include <assert.h>
#include <stdio.h>

#include "../../loader/src/ptracer/zygote_restart_guard.h"

static struct timespec ts(time_t sec, long nsec) {
  struct timespec value = {.tv_sec = sec, .tv_nsec = nsec};
  return value;
}

static void test_threshold_and_window(void) {
  struct zygote_restart_guard guard = {0};
  assert(!zygote_restart_guard_record(&guard, ts(100, 0), 30, 5));
  assert(!zygote_restart_guard_record(&guard, ts(105, 0), 30, 5));
  assert(!zygote_restart_guard_record(&guard, ts(110, 0), 30, 5));
  assert(!zygote_restart_guard_record(&guard, ts(115, 0), 30, 5));
  assert(zygote_restart_guard_record(&guard, ts(120, 0), 30, 5));
  assert(guard.event_count == 5);

  /* A new burst starts once the first event is outside the 30-second window. */
  assert(!zygote_restart_guard_record(&guard, ts(130, 0), 30, 5));
  assert(guard.event_count == 1);
}

static void test_slow_restart_chain_does_not_accumulate(void) {
  struct zygote_restart_guard guard = {0};
  assert(!zygote_restart_guard_record(&guard, ts(10, 0), 30, 3));
  assert(!zygote_restart_guard_record(&guard, ts(39, 0), 30, 3));
  assert(!zygote_restart_guard_record(&guard, ts(68, 0), 30, 3));
  assert(guard.event_count == 1);
}

static void test_exact_boundary(void) {
  struct zygote_restart_guard guard = {0};
  assert(!zygote_restart_guard_record(&guard, ts(10, 900000000), 30, 2));
  /* 29.5 seconds elapsed: still within the burst window. */
  assert(zygote_restart_guard_record(&guard, ts(40, 400000000), 30, 2));
}

static void test_clock_rollback_resets_window(void) {
  struct zygote_restart_guard guard = {0};
  assert(!zygote_restart_guard_record(&guard, ts(200, 0), 30, 2));
  assert(!zygote_restart_guard_record(&guard, ts(199, 0), 30, 2));
  assert(guard.event_count == 1);
  assert(zygote_restart_guard_record(&guard, ts(200, 0), 30, 2));
}

static void test_saturation_and_independent_abis(void) {
  struct zygote_restart_guard a = {0}, b = {0};
  assert(!zygote_restart_guard_record(&a, ts(1, 0), 30, 2));
  assert(!zygote_restart_guard_record(&b, ts(1, 0), 30, 2));
  assert(zygote_restart_guard_record(&a, ts(2, 0), 30, 2));
  assert(a.event_count == 2 && b.event_count == 1);
  assert(zygote_restart_guard_record(&a, ts(3, 0), 30, 2));
  assert(a.event_count == 2);
}

static void test_invalid_input(void) {
  struct zygote_restart_guard guard = {0};
  assert(!zygote_restart_guard_record(NULL, ts(1, 0), 30, 2));
  assert(!zygote_restart_guard_record(&guard, ts(1, 0), 0, 2));
  assert(!zygote_restart_guard_record(&guard, ts(1, 0), 30, 0));
  assert(!zygote_restart_guard_record(&guard, ts(1, 1000000000L), 30, 2));
  assert(!guard.initialized);
}

int main(void) {
  test_threshold_and_window();
  test_slow_restart_chain_does_not_accumulate();
  test_exact_boundary();
  test_clock_rollback_resets_window();
  test_saturation_and_independent_abis();
  test_invalid_input();
  puts("zygote restart guard tests: PASS");
  return 0;
}
