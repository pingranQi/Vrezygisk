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
  monitor_event_callback_t callback;
};

struct monitor_event_loop {
  int epoll_fd;
  int wake_fd;
  atomic_bool running;
  size_t source_count;
  struct monitor_event_source sources[MONITOR_EVENT_LOOP_MAX_SOURCES];
};

/* Register sources before run(). The loop owns only epoll_fd and wake_fd. */
int monitor_event_loop_init(struct monitor_event_loop *loop);
int monitor_event_loop_register(struct monitor_event_loop *loop,
                                monitor_event_callback_t callback,
                                int fd, uint32_t events);
/* Remove a registered descriptor before closing it or allowing fd reuse. */
int monitor_event_loop_unregister(struct monitor_event_loop *loop, int fd);
int monitor_event_loop_run(struct monitor_event_loop *loop);
void monitor_event_loop_stop(struct monitor_event_loop *loop);
void monitor_event_loop_destroy(struct monitor_event_loop *loop);

#endif /* VREZYGISK_MONITOR_EVENT_LOOP_H */
