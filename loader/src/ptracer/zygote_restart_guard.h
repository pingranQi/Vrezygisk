#ifndef VREZYGISK_ZYGOTE_RESTART_GUARD_H
#define VREZYGISK_ZYGOTE_RESTART_GUARD_H

#include <stdbool.h>
#include <time.h>

/* Per-ABI, monotonic sliding-window restart guard. No allocation or locks. */
struct zygote_restart_guard {
  struct timespec last_event;
  unsigned int event_count;
  bool initialized;
};

static inline bool zygote_restart_guard_record(
    struct zygote_restart_guard *guard, struct timespec now,
    time_t window_seconds, unsigned int max_events) {
  if (guard == NULL || window_seconds <= 0 || max_events == 0 ||
      now.tv_sec < 0 || now.tv_nsec < 0 || now.tv_nsec >= 1000000000L) {
    return false;
  }

  bool within_window = false;
  if (guard->initialized && now.tv_sec >= guard->last_event.tv_sec) {
    time_t seconds = now.tv_sec - guard->last_event.tv_sec;
    within_window = seconds < window_seconds ||
        (seconds == window_seconds && now.tv_nsec < guard->last_event.tv_nsec);
  }

  if (within_window) {
    if (guard->event_count < max_events) guard->event_count++;
  } else {
    /* First event, expired window, or monotonic clock anomaly: restart window. */
    guard->event_count = 1;
  }

  guard->last_event = now;
  guard->initialized = true;
  return guard->event_count >= max_events;
}

#endif /* VREZYGISK_ZYGOTE_RESTART_GUARD_H */
