#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>
#include <sys/epoll.h>
#include <sys/socket.h>

#include "../../loader/src/ptracer/monitor_event_loop.h"

static struct monitor_event_loop *active_loop;
static int active_fd;
static int active_peer_fd;
static int callback_count;
static int second_callback_count;

static void on_readable(void) {
  char value;
  assert(read(active_fd, &value, sizeof(value)) == 1);
  ++callback_count;
  monitor_event_loop_stop(active_loop);
}

static void on_second_readable(void) {
  char value;
  assert(read(active_fd, &value, sizeof(value)) == 1);
  ++second_callback_count;
  monitor_event_loop_stop(active_loop);
}

static void on_unregister_and_reregister(void) {
  char value;
  assert(read(active_fd, &value, sizeof(value)) == 1);
  ++callback_count;

  assert(monitor_event_loop_unregister(active_loop, active_fd) == 0);
  errno = 0;
  assert(monitor_event_loop_unregister(active_loop, active_fd) == -1);
  assert(errno == ENOENT);

  /* Re-register the same fd with a new token while dispatching an event. */
  assert(monitor_event_loop_register(active_loop, on_second_readable,
                                     active_fd, EPOLLIN) == 0);
  assert(write(active_peer_fd, "y", 1) == 1);
}

static void test_dispatch_and_cloexec(void) {
  struct monitor_event_loop loop;
  int pair[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
  assert(monitor_event_loop_init(&loop) == 0);

  assert((fcntl(loop.epoll_fd, F_GETFD) & FD_CLOEXEC) != 0);
  assert((fcntl(loop.wake_fd, F_GETFD) & FD_CLOEXEC) != 0);

  active_loop = &loop;
  active_fd = pair[0];
  callback_count = 0;
  assert(monitor_event_loop_register(&loop, on_readable, pair[0], EPOLLIN) == 0);
  assert(write(pair[1], "x", 1) == 1);
  assert(monitor_event_loop_run(&loop) == 0);
  assert(callback_count == 1);

  monitor_event_loop_destroy(&loop);
  close(pair[0]);
  close(pair[1]);
}

static void test_dynamic_unregister_reregister(void) {
  struct monitor_event_loop loop;
  int pair[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
  assert(monitor_event_loop_init(&loop) == 0);

  active_loop = &loop;
  active_fd = pair[0];
  active_peer_fd = pair[1];
  callback_count = 0;
  second_callback_count = 0;

  assert(monitor_event_loop_register(&loop, on_unregister_and_reregister,
                                     pair[0], EPOLLIN) == 0);
  assert(write(pair[1], "x", 1) == 1);
  assert(monitor_event_loop_run(&loop) == 0);

  assert(callback_count == 1);
  assert(second_callback_count == 1);
  assert(loop.source_count == 1);

  assert(monitor_event_loop_unregister(&loop, pair[0]) == 0);
  assert(loop.source_count == 0);

  monitor_event_loop_destroy(&loop);
  close(pair[0]);
  close(pair[1]);
}

static void *run_loop(void *opaque) {
  struct monitor_event_loop *loop = opaque;
  intptr_t result = monitor_event_loop_run(loop);
  return (void *)result;
}

static void test_external_stop_wakes_waiter(void) {
  struct monitor_event_loop loop;
  pthread_t thread;
  assert(monitor_event_loop_init(&loop) == 0);
  assert(pthread_create(&thread, NULL, run_loop, &loop) == 0);

  struct timespec pause = {.tv_sec = 0, .tv_nsec = 10000000};
  nanosleep(&pause, NULL);
  monitor_event_loop_stop(&loop);

  void *result = (void *)-1;
  assert(pthread_join(thread, &result) == 0);
  assert((intptr_t)result == 0);
  monitor_event_loop_destroy(&loop);
}

static void test_bad_descriptor_fails_without_spin(void) {
  struct monitor_event_loop loop;
  int pipefd[2];
  assert(pipe(pipefd) == 0);
  assert(monitor_event_loop_init(&loop) == 0);
  assert(monitor_event_loop_register(&loop, on_readable, pipefd[0], EPOLLIN) == 0);
  close(pipefd[1]);

  errno = 0;
  assert(monitor_event_loop_run(&loop) == -1);
  assert(errno == EIO);

  monitor_event_loop_destroy(&loop);
  close(pipefd[0]);
}

static void test_invalid_and_duplicate_registration(void) {
  struct monitor_event_loop loop;
  int pair[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
  assert(monitor_event_loop_init(&loop) == 0);
  assert(monitor_event_loop_register(&loop, NULL, pair[0], EPOLLIN) == -1);
  assert(monitor_event_loop_register(&loop, on_readable, -1, EPOLLIN) == -1);
  assert(monitor_event_loop_register(&loop, on_readable, pair[0], EPOLLIN) == 0);
  assert(monitor_event_loop_register(&loop, on_readable, pair[0], EPOLLIN) == -1);
  assert(errno == EEXIST);

  monitor_event_loop_destroy(&loop);
  close(pair[0]);
  close(pair[1]);
}

int main(void) {
  test_dispatch_and_cloexec();
  test_dynamic_unregister_reregister();
  test_external_stop_wakes_waiter();
  test_bad_descriptor_fails_without_spin();
  test_invalid_and_duplicate_registration();
  puts("monitor event loop tests: PASS");
  return 0;
}
