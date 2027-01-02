/* loader/src/ptracer/tracee_tracker.h */
#ifndef VREZYGISK_TRACEE_TRACKER_H
#define VREZYGISK_TRACEE_TRACKER_H

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/types.h>

struct tracee_tracker {
  pid_t *pids;
  size_t count;
  size_t capacity;
};

static inline void tracee_tracker_init(struct tracee_tracker *tracker) {
  if (tracker == NULL) return;
  tracker->pids = NULL;
  tracker->count = 0;
  tracker->capacity = 0;
}

static inline bool tracee_tracker_contains(const struct tracee_tracker *tracker,
                                           pid_t pid) {
  if (tracker == NULL || pid <= 0) return false;
  for (size_t i = 0; i < tracker->count; ++i) {
    if (tracker->pids[i] == pid) return true;
  }
  return false;
}

static inline bool tracee_tracker_add(struct tracee_tracker *tracker,
                                      pid_t pid) {
  if (tracker == NULL || pid <= 0) {
    errno = EINVAL;
    return false;
  }
  if (tracee_tracker_contains(tracker, pid)) return true;

  if (tracker->count == tracker->capacity) {
    size_t next_capacity = tracker->capacity == 0 ? 16 : tracker->capacity * 2;
    if (next_capacity < tracker->capacity ||
        next_capacity > SIZE_MAX / sizeof(*tracker->pids)) {
      errno = ENOMEM;
      return false;
    }

    pid_t *next = realloc(tracker->pids, next_capacity * sizeof(*tracker->pids));
    if (next == NULL) return false;
    tracker->pids = next;
    tracker->capacity = next_capacity;
  }

  tracker->pids[tracker->count++] = pid;
  return true;
}

static inline bool tracee_tracker_remove(struct tracee_tracker *tracker,
                                         pid_t pid) {
  if (tracker == NULL || pid <= 0) {
    errno = EINVAL;
    return false;
  }

  for (size_t i = 0; i < tracker->count; ++i) {
    if (tracker->pids[i] != pid) continue;
    tracker->pids[i] = tracker->pids[tracker->count - 1];
    --tracker->count;
    return true;
  }

  errno = ENOENT;
  return false;
}

static inline void tracee_tracker_destroy(struct tracee_tracker *tracker) {
  if (tracker == NULL) return;
  free(tracker->pids);
  tracker->pids = NULL;
  tracker->count = 0;
  tracker->capacity = 0;
}

#endif /* VREZYGISK_TRACEE_TRACKER_H */
