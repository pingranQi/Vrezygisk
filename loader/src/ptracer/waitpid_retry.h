#ifndef VREZYGISK_WAITPID_RETRY_H
#define VREZYGISK_WAITPID_RETRY_H

#include <errno.h>
#include <sys/types.h>
#include <sys/wait.h>

/* Retry interrupted waitpid calls; preserve all other results and errno. */
static inline pid_t waitpid_retry(pid_t pid, int *status, int options) {
  pid_t result;
  do {
    result = waitpid(pid, status, options);
  } while (result == -1 && errno == EINTR);
  return result;
}

#endif /* VREZYGISK_WAITPID_RETRY_H */
