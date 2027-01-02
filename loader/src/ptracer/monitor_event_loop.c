#include <errno.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <unistd.h>

#include "monitor_event_loop.h"

static void close_if_open(int *fd) {
  if (*fd >= 0) {
    close(*fd);
    *fd = -1;
  }
}

static bool source_token_in_use(const struct monitor_event_loop *loop,
                                uint64_t token) {
  for (size_t i = 0; i < loop->source_count; ++i) {
    if (loop->sources[i].token == token) return true;
  }
  return false;
}

static uint64_t allocate_source_token(struct monitor_event_loop *loop) {
  /* Token zero is reserved for the eventfd wake source. */
  for (size_t attempt = 0;
       attempt < MONITOR_EVENT_LOOP_MAX_SOURCES + 1;
       ++attempt) {
    uint64_t token = loop->next_token++;
    if (token == 0) continue;
    if (!source_token_in_use(loop, token)) return token;
  }

  errno = EOVERFLOW;
  return 0;
}

int monitor_event_loop_init(struct monitor_event_loop *loop) {
  if (loop == NULL) {
    errno = EINVAL;
    return -1;
  }

  memset(loop, 0, sizeof(*loop));
  loop->epoll_fd = -1;
  loop->wake_fd = -1;
  loop->next_token = 1;
  atomic_init(&loop->running, false);

  loop->epoll_fd = epoll_create1(EPOLL_CLOEXEC);
  if (loop->epoll_fd == -1) return -1;

  loop->wake_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  if (loop->wake_fd == -1) {
    int saved_errno = errno;
    close_if_open(&loop->epoll_fd);
    errno = saved_errno;
    return -1;
  }

  struct epoll_event wake_event = {
    .events = EPOLLIN,
    .data.u64 = 0
  };
  if (epoll_ctl(loop->epoll_fd, EPOLL_CTL_ADD, loop->wake_fd,
                &wake_event) == -1) {
    int saved_errno = errno;
    close_if_open(&loop->wake_fd);
    close_if_open(&loop->epoll_fd);
    errno = saved_errno;
    return -1;
  }

  atomic_store_explicit(&loop->running, true, memory_order_release);
  return 0;
}

int monitor_event_loop_register(struct monitor_event_loop *loop,
                                monitor_event_callback_t callback,
                                int fd, uint32_t events) {
  if (loop == NULL || loop->epoll_fd < 0 || callback == NULL ||
      fd < 0 || events == 0 ||
      !atomic_load_explicit(&loop->running, memory_order_acquire)) {
    errno = EINVAL;
    return -1;
  }

  if (fd == loop->wake_fd) {
    errno = EINVAL;
    return -1;
  }

  for (size_t i = 0; i < loop->source_count; ++i) {
    if (loop->sources[i].fd == fd) {
      errno = EEXIST;
      return -1;
    }
  }

  if (loop->source_count >= MONITOR_EVENT_LOOP_MAX_SOURCES) {
    errno = ENOSPC;
    return -1;
  }

  uint64_t token = allocate_source_token(loop);
  if (token == 0) return -1;

  struct epoll_event event = {
    .events = events,
    .data.u64 = token
  };
  if (epoll_ctl(loop->epoll_fd, EPOLL_CTL_ADD, fd, &event) == -1) {
    return -1;
  }

  loop->sources[loop->source_count++] = (struct monitor_event_source) {
    .fd = fd,
    .token = token,
    .callback = callback
  };
  return 0;
}

int monitor_event_loop_unregister(struct monitor_event_loop *loop, int fd) {
  if (loop == NULL || loop->epoll_fd < 0 || fd < 0 ||
      fd == loop->wake_fd) {
    errno = EINVAL;
    return -1;
  }

  size_t index = loop->source_count;
  for (size_t i = 0; i < loop->source_count; ++i) {
    if (loop->sources[i].fd == fd) {
      index = i;
      break;
    }
  }

  if (index == loop->source_count) {
    errno = ENOENT;
    return -1;
  }

  /*
   * Closing the final descriptor for an epoll source removes it implicitly.
   * ENOENT/EBADF therefore mean there is no kernel registration left to delete.
   * Callers should still unregister before close to avoid descriptor reuse.
   */
  if (epoll_ctl(loop->epoll_fd, EPOLL_CTL_DEL, fd, NULL) == -1 &&
      errno != ENOENT && errno != EBADF) {
    return -1;
  }

  if (index + 1 < loop->source_count) {
    memmove(&loop->sources[index], &loop->sources[index + 1],
            (loop->source_count - index - 1) * sizeof(loop->sources[0]));
  }
  --loop->source_count;
  memset(&loop->sources[loop->source_count], 0,
         sizeof(loop->sources[loop->source_count]));
  return 0;
}

void monitor_event_loop_stop(struct monitor_event_loop *loop) {
  if (loop == NULL) return;

  atomic_store_explicit(&loop->running, false, memory_order_release);
  if (loop->wake_fd < 0) return;

  const uint64_t one = 1;
  ssize_t written;
  do {
    written = write(loop->wake_fd, &one, sizeof(one));
  } while (written == -1 && errno == EINTR);
  /* EAGAIN means a wakeup is already pending. */
}

static monitor_event_callback_t find_callback(
    const struct monitor_event_loop *loop, uint64_t token) {
  for (size_t i = 0; i < loop->source_count; ++i) {
    if (loop->sources[i].token == token) return loop->sources[i].callback;
  }
  return NULL;
}

int monitor_event_loop_run(struct monitor_event_loop *loop) {
  if (loop == NULL || loop->epoll_fd < 0 || loop->wake_fd < 0) {
    errno = EINVAL;
    return -1;
  }

  struct epoll_event events[MONITOR_EVENT_LOOP_MAX_SOURCES + 1];
  while (atomic_load_explicit(&loop->running, memory_order_acquire)) {
    int count = epoll_wait(loop->epoll_fd, events,
                           MONITOR_EVENT_LOOP_MAX_SOURCES + 1, -1);
    if (count == -1) {
      if (errno == EINTR) continue;
      return -1;
    }

    for (int i = 0; i < count; ++i) {
      const uint64_t token = events[i].data.u64;
      if (token == 0) {
        uint64_t value;
        ssize_t got;
        do {
          got = read(loop->wake_fd, &value, sizeof(value));
        } while (got == -1 && errno == EINTR);
        if (got == -1 && errno != EAGAIN) return -1;
        continue;
      }

      /*
       * Resolve by registration token, not fd. A source can be unregistered
       * and its fd reused while events from this epoll_wait batch are pending.
       * The old token then has no owner and is safely ignored.
       */
      monitor_event_callback_t callback = find_callback(loop, token);
      if (callback == NULL) continue;

      if (events[i].events & (EPOLLERR | EPOLLHUP)) {
        errno = EIO;
        return -1;
      }

      callback();

      if (!atomic_load_explicit(&loop->running, memory_order_acquire)) break;
    }
  }

  return 0;
}

void monitor_event_loop_destroy(struct monitor_event_loop *loop) {
  if (loop == NULL) return;

  monitor_event_loop_stop(loop);
  close_if_open(&loop->epoll_fd);
  close_if_open(&loop->wake_fd);
  loop->source_count = 0;
  memset(loop->sources, 0, sizeof(loop->sources));
}
