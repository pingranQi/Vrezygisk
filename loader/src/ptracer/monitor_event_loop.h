#ifndef VREZYGISK_MONITOR_EVENT_LOOP_H
#define VREZYGISK_MONITOR_EVENT_LOOP_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MONITOR_EVENT_LOOP_MAX_SOURCES 16

typedef void (*monitor_event_callback_t)(void);

struct monitor_event_source {
  int fd;
  uint64_t token;
  monitor_event_callback_t callback;
};

struct monitor_event_loop {
  int epoll_fd;
  int wake_fd;
  atomic_bool running;
  size_t source_count;
  uint64_t next_token;
  struct monitor_event_source sources[MONITOR_EVENT_LOOP_MAX_SOURCES];
};

int monitor_event_loop_init(struct monitor_event_loop *loop);

/*
 * Source mutations are single-threaded: call before run(), or from a callback
 * executing on the event-loop thread. The caller retains ownership of source
 * FDs and must unregister before closing/reusing one.
 */
int monitor_event_loop_register(struct monitor_event_loop *loop,
                                monitor_event_callback_t callback,
                                int fd, uint32_t events);
int monitor_event_loop_unregister(struct monitor_event_loop *loop, int fd);

int monitor_event_loop_run(struct monitor_event_loop *loop);
void monitor_event_loop_stop(struct monitor_event_loop *loop);
void monitor_event_loop_destroy(struct monitor_event_loop *loop);

#endif /* VREZYGISK_MONITOR_EVENT_LOOP_H */
