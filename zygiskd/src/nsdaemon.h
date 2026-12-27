#ifndef NSDAEMON_H
#define NSDAEMON_H

#include <stdbool.h>
#include <sys/types.h>

#include "root_impl/common.h"

/* Detect whether KernelSU SUSFS is active in the current kernel. */
bool nsdaemon_susfs_active(void);

/*
 * Start the persistent clean mount-namespace daemon for `target_pid`.
 * Returns the PID of the running nsdaemon child, or -1 on error.
 * The daemon holds a private MS_SLAVE|MS_REC mount namespace and watches
 * /proc/self/mountinfo (POLLERR|POLLPRI) to detach newly propagated root mounts.
 */
pid_t nsdaemon_start(pid_t target_pid, struct root_impl impl, int *out_ns_fd);

/* Stop a running nsdaemon child cleanly. */
void nsdaemon_stop(pid_t *pid_slot, int *ns_fd_slot);

#endif /* NSDAEMON_H */
