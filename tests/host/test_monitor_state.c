#include <assert.h>
#include <stdio.h>

#include "../../loader/src/ptracer/monitor_state.h"

static void test_start_transitions(void) {
  assert(monitor_state_transition(TRACING, MONITOR_STATE_START) == TRACING);
  assert(monitor_state_transition(STOPPING, MONITOR_STATE_START) == TRACING);
  assert(monitor_state_transition(STOPPED, MONITOR_STATE_START) == TRACING);
  assert(monitor_state_transition(IDLE, MONITOR_STATE_START) == TRACING);
  assert(monitor_state_transition(EXITING, MONITOR_STATE_START) == EXITING);
}

static void test_stop_transitions(void) {
  assert(monitor_state_transition(TRACING, MONITOR_STATE_STOP) == STOPPING);
  assert(monitor_state_transition(STOPPING, MONITOR_STATE_STOP) == STOPPING);
  assert(monitor_state_transition(STOPPED, MONITOR_STATE_STOP) == STOPPED);
  assert(monitor_state_transition(IDLE, MONITOR_STATE_STOP) == STOPPED);
  assert(monitor_state_transition(EXITING, MONITOR_STATE_STOP) == EXITING);
}

static void test_ptrace_stop_completion(void) {
  assert(monitor_state_transition(STOPPING, MONITOR_STATE_STOPPED_EVENT) == STOPPED);
  assert(monitor_state_transition(TRACING, MONITOR_STATE_STOPPED_EVENT) == TRACING);
  assert(monitor_state_transition(STOPPED, MONITOR_STATE_STOPPED_EVENT) == STOPPED);
  assert(monitor_state_transition(IDLE, MONITOR_STATE_STOPPED_EVENT) == IDLE);
  assert(monitor_state_transition(EXITING, MONITOR_STATE_STOPPED_EVENT) == EXITING);
}

static void test_idle_transitions(void) {
  assert(monitor_state_transition(TRACING, MONITOR_STATE_IDLE_ENTER) == IDLE);
  assert(monitor_state_transition(STOPPING, MONITOR_STATE_IDLE_ENTER) == STOPPING);
  assert(monitor_state_transition(STOPPED, MONITOR_STATE_IDLE_ENTER) == STOPPED);
  assert(monitor_state_transition(IDLE, MONITOR_STATE_IDLE_ENTER) == IDLE);
  assert(monitor_state_transition(IDLE, MONITOR_STATE_IDLE_RECOVER) == TRACING);
  assert(monitor_state_transition(TRACING, MONITOR_STATE_IDLE_RECOVER) == TRACING);
  assert(monitor_state_transition(STOPPED, MONITOR_STATE_IDLE_RECOVER) == STOPPED);
}

static void test_exit_is_terminal(void) {
  assert(monitor_state_transition(TRACING, MONITOR_STATE_EXIT) == EXITING);
  assert(monitor_state_transition(STOPPING, MONITOR_STATE_EXIT) == EXITING);
  assert(monitor_state_transition(STOPPED, MONITOR_STATE_EXIT) == EXITING);
  assert(monitor_state_transition(IDLE, MONITOR_STATE_EXIT) == EXITING);
  assert(monitor_state_transition(EXITING, MONITOR_STATE_EXIT) == EXITING);
  assert(monitor_state_transition(EXITING, MONITOR_STATE_START) == EXITING);
}

int main(void) {
  test_start_transitions();
  test_stop_transitions();
  test_ptrace_stop_completion();
  test_idle_transitions();
  test_exit_is_terminal();
  puts("monitor state tests: PASS");
  return 0;
}
