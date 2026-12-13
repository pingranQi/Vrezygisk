#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <unistd.h>

#include "../../loader/src/ptracer/pidfd_utils.h"

int main(void) {
  unsigned long long starttime = 0;
  assert(rz_read_proc_starttime(getpid(), &starttime));
  assert(starttime > 0);

#if defined(SYS_pidfd_open) && defined(SYS_pidfd_send_signal)
  /* Signal 0 checks that the pidfd still refers to the captured process. */
  assert(rz_pidfd_signal_checked(getpid(), starttime, 0));

  errno = 0;
  assert(!rz_pidfd_signal_checked(getpid(), starttime + 1, 0));
  assert(errno == ESRCH);
#else
  errno = 0;
  assert(!rz_pidfd_signal_checked(getpid(), starttime, 0));
  assert(errno == ENOSYS);
#endif

  errno = 0;
  assert(!rz_read_proc_starttime(-1, &starttime));
  assert(errno == EINVAL);

  puts("pidfd identity tests passed");
  return 0;
}
