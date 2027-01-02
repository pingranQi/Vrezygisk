#ifndef VREZYGISK_MONITOR_STATE_H
#define VREZYGISK_MONITOR_STATE_H

enum ptracer_tracing_state {
  TRACING,
  STOPPING,
  STOPPED,
  EXITING,
  /* Fully injected and detached from init while watching zygote pidfds. */
  IDLE
};

enum monitor_state_event {
  MONITOR_STATE_START,
  MONITOR_STATE_STOP,
  MONITOR_STATE_STOPPED_EVENT,
  MONITOR_STATE_EXIT,
  MONITOR_STATE_IDLE_ENTER,
  MONITOR_STATE_IDLE_RECOVER
};

/* Pure transition function: ptrace/timerfd/epoll side effects stay in monitor.c. */
static inline enum ptracer_tracing_state monitor_state_transition(
    enum ptracer_tracing_state current, enum monitor_state_event event) {
  switch (event) {
    case MONITOR_STATE_START:
      if (current == STOPPING || current == STOPPED || current == IDLE)
        return TRACING;
      return current;
    case MONITOR_STATE_STOP:
      if (current == TRACING) return STOPPING;
      if (current == IDLE) return STOPPED;
      return current;
    case MONITOR_STATE_STOPPED_EVENT:
      return current == STOPPING ? STOPPED : current;
    case MONITOR_STATE_EXIT:
      return EXITING;
    case MONITOR_STATE_IDLE_ENTER:
      return current == TRACING ? IDLE : current;
    case MONITOR_STATE_IDLE_RECOVER:
      return current == IDLE ? TRACING : current;
  }
  return current;
}

#endif /* VREZYGISK_MONITOR_STATE_H */
