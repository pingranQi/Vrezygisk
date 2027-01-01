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

int monitor_event_loop_init(struct monitor_event_loop *loop) {
  if (loop == NULL) {
    errno = EINVAL;
    return -1;
  }

  memset(loop, 0, sizeof(*loop));
  loop->epoll_fd = -1;
  loop->wake_fd = -1;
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
    .data.fd = loop->wake_fd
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

  struct epoll_event event = {
    .events = events,
    .data.fd = fd
  };
  if (epoll_ctl(loop->epoll_fd, EPOLL_CTL_ADD, fd, &event) == -1) {
    return -1;
  }

  loop->sources[loop->source_count++] = (struct monitor_event_source) {
    .fd = fd,
    .callback = callback
  };
  return 0;
}

int monitor_event_loop_unregister(struct monitor_event_loop *loop, int fd) {
  if (loop == NULL || loop->epoll_fd < 0 || fd < 0 || fd == loop->wake_fd) {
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

  /* Closing a descriptor implicitly removes it from epoll on Linux. */
  if (epoll_ctl(loop->epoll_fd, EPOLL_CTL_DEL, fd, NULL) == -1 &&
      errno != ENOENT && errno != EBADF) {
    return -1;
  }

  for (size_t i = index + 1; i < loop->source_count; ++i)
    loop->sources[i - 1] = loop->sources[i];

  loop->source_count--;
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
    const struct monitor_event_loop *loop, int fd) {
  for (size_t i = 0; i < loop->source_count; ++i) {
    if (loop->sources[i].fd == fd) return loop->sources[i].callback;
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
      const int fd = events[i].data.fd;
      if (fd == loop->wake_fd) {
        uint64_t value;
        ssize_t got;
        do {
          got = read(loop->wake_fd, &value, sizeof(value));
        } while (got == -1 && errno == EINTR);
        if (got == -1 && errno != EAGAIN) return -1;
        continue;
      }

      if (events[i].events & (EPOLLERR | EPOLLHUP)) {
        /* Fail closed instead of repeatedly dispatching a permanently bad fd. */
        errno = EIO;
        return -1;
      }

      monitor_event_callback_t callback = find_callback(loop, fd);
      if (callback != NULL) callback();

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
