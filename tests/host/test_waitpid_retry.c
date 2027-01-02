#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../../loader/src/ptracer/waitpid_retry.h"

static volatile sig_atomic_t alarm_seen;

static void on_alarm(int signo) {
  (void)signo;
  alarm_seen = 1;
}

static void test_waitpid_retry_after_eintr(void) {
  struct sigaction action;
  struct sigaction old_action;
  memset(&action, 0, sizeof(action));
  action.sa_handler = on_alarm;
  sigemptyset(&action.sa_mask);
  assert(sigaction(SIGALRM, &action, &old_action) == 0);

  pid_t child = fork();
  assert(child >= 0);
  if (child == 0) {
    usleep(150000);
    _exit(23);
  }

  struct itimerval timer = {
    .it_interval = { .tv_sec = 0, .tv_usec = 0 },
    .it_value = { .tv_sec = 0, .tv_usec = 20000 }
  };
  alarm_seen = 0;
  assert(setitimer(ITIMER_REAL, &timer, NULL) == 0);

  int status = 0;
  pid_t waited = waitpid_retry(child, &status, 0);

  struct itimerval disarmed = { 0 };
  (void)setitimer(ITIMER_REAL, &disarmed, NULL);
  assert(sigaction(SIGALRM, &old_action, NULL) == 0);

  assert(alarm_seen == 1);
  assert(waited == child);
  assert(WIFEXITED(status));
  assert(WEXITSTATUS(status) == 23);
}

static void test_waitpid_retry_preserves_stop_status(void) {
  pid_t child = fork();
  assert(child >= 0);
  if (child == 0) {
    raise(SIGSTOP);
    _exit(0);
  }

  int status = 0;
  assert(waitpid_retry(child, &status, WUNTRACED) == child);
  assert(WIFSTOPPED(status));
  assert(WSTOPSIG(status) == SIGSTOP);

  assert(kill(child, SIGCONT) == 0);
  assert(waitpid_retry(child, &status, 0) == child);
  assert(WIFEXITED(status));
  assert(WEXITSTATUS(status) == 0);
}

int main(void) {
  test_waitpid_retry_after_eintr();
  test_waitpid_retry_preserves_stop_status();
  puts("waitpid retry tests: PASS");
  return 0;
}
