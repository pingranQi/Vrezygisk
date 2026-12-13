#include <stdio.h>
#include <errno.h>
#include <inttypes.h>
#include <string.h>
#include <fcntl.h>

#include <link.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/wait.h>

#include <elf.h>
#include <unistd.h>

#define LOG_TAG "zygisk-injector" LP_SELECT("32", "64")

#include "misc.h"
#include "utils.h"
#include "pidfd_utils.h"

#include "remote_csoloader.h"

bool is_arm64_process(pid_t pid) {
  char exe_path[64];
  snprintf(exe_path, sizeof(exe_path), "/proc/%d/exe", pid);

  int fd = open(exe_path, O_RDONLY | O_CLOEXEC);
  if (fd == -1) {
    PLOGE("open target executable %s", exe_path);
    return false;
  }

  Elf64_Ehdr ehdr;
  ssize_t nread = pread(fd, &ehdr, sizeof(ehdr), 0);
  close(fd);

  if (nread != (ssize_t)sizeof(ehdr) ||
      memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 ||
      ehdr.e_ident[EI_CLASS] != ELFCLASS64 ||
      ehdr.e_ident[EI_DATA] != ELFDATA2LSB ||
      ehdr.e_machine != EM_AARCH64) {
    LOGW("Refusing non-AArch64/64-bit target process %d", pid);
    return false;
  }

  return true;
}

bool inject_on_main(int pid, const char *lib_path, uintptr_t libc_init_target, uintptr_t libc_init_got_slot) {
  LOGI("injecting %s to zygote %d via GOT hook", lib_path, pid);

  uintptr_t break_addr = (uintptr_t)((intptr_t)(-0x0F & ~1) | (intptr_t)(libc_init_target & 1));
  if (!ptrace_poke_uintptr(pid, libc_init_got_slot, break_addr)) {
    LOGE("Failed to patch GOT slot with break_addr");

    return false;
  }

  if (ptrace(PTRACE_CONT, pid, 0, 0) == -1) {
    PLOGE("Failed to continue to GOT break");

    return false;
  }

  int status = 0;
  wait_for_trace(pid, &status, __WALL);

  if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGSEGV) {
    char status_str[64];
    parse_status(status, status_str, sizeof(status_str));

    LOGE("expected SIGSEGV on __libc_init GOT call, got: %s", status_str);

    return false;
  }

  /* INFO: Read the stale ptrace_message left by earlier ptrace event stops. */
  unsigned long ptrace_msg = 0;
  if (ptrace(PTRACE_GETEVENTMSG, pid, 0, &ptrace_msg) == -1) {
    PLOGE("Failed to get ptrace message");
    return false;
  }
  LOGD("ptrace message: %lu", ptrace_msg);

  struct user_regs_struct regs = { 0 };
  if (!get_regs(pid, &regs)) {
    LOGE("Failed to get regs after GOT break");

    return false;
  }

  /* Restore valid __libc_init pointer to RELRO GOT slot via PTRACE_POKEDATA fallback */
  if (!ptrace_poke_uintptr(pid, libc_init_got_slot, libc_init_target)) {
    LOGE("Failed to restore __libc_init GOT slot");

    return false;
  }

  struct user_regs_struct backup;
  memcpy(&backup, &regs, sizeof(regs));

  char pid_str[11];
  snprintf(pid_str, sizeof(pid_str), "%d", pid);

  struct maps_info *map = parse_maps(pid_str);
  if (!map) {
    LOGE("Failed to parse remote maps after GOT break");

    return false;
  }

  struct maps_info *local_map = parse_maps("self");
  if (!local_map) {
    LOGE("Failed to parse local maps");

    free_maps(map);

    return false;
  }

  void *libc_return_addr = find_module_return_addr(map, "libc.so");
  if (libc_return_addr == NULL) {
    LOGE("Failed to find libc return address in target maps");
    free_maps(local_map);
    free_maps(map);
    return false;
  }

  uintptr_t remote_base = 0, injector_entry = 0;
  size_t remote_size = 0;

  if (!remote_csoloader_load_and_resolve_entry(pid, &regs, map, local_map, lib_path, &remote_base, &remote_size, &injector_entry)) {
    LOGE("Remote CSOLoader mapping failed");

    free_maps(local_map);
    free_maps(map);

    return false;
  }

  free_maps(local_map);
  free_maps(map);

  long args[4] = {
    (long)remote_base,
    (long)remote_size,
    0,
    /* INFO: Clear stale ptrace_message only when it is non-zero. */
    ptrace_msg != 0 ? 1 : 0
  };
  remote_call(pid, &regs, injector_entry, (uintptr_t)libc_return_addr, args, 4);

  bool injector_ok = false;
  #if defined(__arm__)
    injector_ok = (((uintptr_t)regs.REG_IP & ~1u) == ((uintptr_t)libc_return_addr & ~1u));
  #else
    injector_ok = ((uintptr_t)regs.REG_IP == (uintptr_t)libc_return_addr);
  #endif

  if (!injector_ok) {
    LOGE("injector entry faulted at %p", (void *)regs.REG_IP);

    backup.REG_IP = (long)libc_init_target;
    if (!set_regs(pid, &backup))
      LOGE("Failed to restore tracee registers after injector failure");

    return false;
  }

  backup.REG_IP = (long)libc_init_target;
  if (!set_regs(pid, &backup)) return false;

  LOGD("injection complete, instruction pointer reset to __libc_init (%p)", (void *)libc_init_target);

  return true;
}

static bool detach_tracee(int pid, int signal) {
  if (ptrace(PTRACE_DETACH, pid, 0, signal) == -1) {
    if (errno == ESRCH) return true;
    PLOGE("PTRACE_DETACH after tracing failure");
    return false;
  }
  return true;
}

#define STOPPED_WITH(sig, event) (WIFSTOPPED(status) && WSTOPSIG(status) == (sig) && (status >> 16) == (event))
#define WAIT_OR_DIE wait_for_trace(pid, &status, __WALL);
#define CONT_OR_DIE                           \
  if (ptrace(PTRACE_CONT, pid, 0, 0) == -1) { \
    PLOGE("cont");                            \
    detach_tracee(pid, SIGCONT);              \
    return false;                             \
  }

bool trace_zygote(int pid, unsigned long long expected_starttime) {
  unsigned long long current_starttime = 0;
  if (!rz_read_proc_starttime((pid_t)pid, &current_starttime) ||
      current_starttime != expected_starttime) {
    LOGE("Refusing to trace PID %d whose process identity changed", pid);
    return false;
  }
  if (!is_arm64_process((pid_t)pid)) {
    LOGE("Refusing to inject into non-ARM64 process %d", pid);
    return false;
  }

  LOGI("start tracing %d (tracer %d)", pid, getpid());

  /* INFO: Set value 0 to make compiler happy. */
  int status = 0;

  struct kernel_version version = parse_kversion();
  if (version.major > 3 || (version.major == 3 && version.minor >= 8)) {
    if (ptrace(PTRACE_SEIZE, pid, 0, PTRACE_O_EXITKILL | PTRACE_O_TRACESECCOMP) == -1) {
      PLOGE("seize");

      return false;
    }

    WAIT_OR_DIE;
  } else {
    if (ptrace(PTRACE_SEIZE, pid, 0, 0) == -1) {
      PLOGE("seize");

      return false;
    }

    WAIT_OR_DIE;
  }

  if (!WIFSTOPPED(status)) {
    char status_str[64];
    parse_status(status, status_str, sizeof(status_str));
    LOGE("Tracee did not enter an initial ptrace-stop: %s", status_str);
    return false;
  }

  /*
   * PTRACE_SEIZE is PID-based. Verify the captured starttime after the initial
   * stop so PID reuse between CLI validation and seize cannot redirect injection.
   */
  current_starttime = 0;
  if (!rz_read_proc_starttime((pid_t)pid, &current_starttime) ||
      current_starttime != expected_starttime) {
    LOGE("Tracee PID %d changed identity during PTRACE_SEIZE", pid);
    (void)detach_tracee(pid, SIGCONT);
    return false;
  }

  if (kill(pid, SIGCONT) == -1) {
    PLOGE("SIGCONT before linker wait");
    (void)detach_tracee(pid, SIGCONT);
    return false;
  }

  if (ptrace(PTRACE_SYSCALL, pid, 0, 0) == -1) {
    PLOGE("PTRACE_SYSCALL before linker wait");
    (void)detach_tracee(pid, SIGCONT);
    return false;
  }

  int dummy = 0;
  if (!wait_for_ptrace_syscall_stop(pid, &dummy)) {
    LOGE("Failed to reach initial ptrace syscall stop");
    if (WIFSTOPPED(dummy)) detach_tracee(pid, SIGCONT);
    return false;
  }

  uintptr_t libc_init_got_slot = 0, libc_init_resolved = 0;
  if (!wait_linker_ready(pid, &libc_init_resolved, &libc_init_got_slot)) {
    LOGE("Failed to wait for linker ready for injection");

    (void)detach_tracee(pid, SIGCONT);

    return false;
  }

  LOGD("Resolved __libc_init at %p (GOT slot %p)", (void *)libc_init_resolved, (void *)libc_init_got_slot);

  if (STOPPED_WITH(SIGSTOP, PTRACE_EVENT_STOP)) {
    const char *lib_path = "/data/adb/modules/rezygisk/lib64/libzygisk.so";
    if (!inject_on_main(pid, lib_path, libc_init_resolved, libc_init_got_slot)) {
      LOGE("failed to inject; detaching tracee to avoid leaving Zygote stopped");
      (void)detach_tracee(pid, SIGCONT);
      return false;
    }

    LOGD("inject done, continue process");
    if (kill(pid, SIGCONT) == -1) {
      PLOGE("kill after injection");
      (void)detach_tracee(pid, SIGCONT);
      return false;
    }

    CONT_OR_DIE
    WAIT_OR_DIE

    if (STOPPED_WITH(SIGTRAP, PTRACE_EVENT_STOP)) {
      CONT_OR_DIE
      WAIT_OR_DIE

      if (STOPPED_WITH(SIGCONT, 0)) {
        LOGD("received SIGCONT");

        /* INFO: Due to kernel bugs, fixed in 5.16+, ptrace_message (msg of
             PTRACE_GETEVENTMSG) may not represent the current state of
             the process. Because we set some options, which alters the
             ptrace_message, we need to call PTRACE_SYSCALL to reset the
             ptrace_message to 0, the default/normal state.
        */
        if (ptrace(PTRACE_SYSCALL, pid, 0, 0) == -1) {
          PLOGE("PTRACE_SYSCALL before final detach");
          (void)detach_tracee(pid, SIGCONT);
          return false;
        }

        WAIT_OR_DIE
        if (!WIFSTOPPED(status)) {
          LOGE("Tracee exited before final detach");
          return false;
        }

        if (!detach_tracee(pid, SIGCONT))
          return false;
      } else {
        char status_str[64];
        parse_status(status, status_str, sizeof(status_str));
        LOGE("Expected SIGCONT after injection, found: %s", status_str);
        (void)detach_tracee(pid, SIGCONT);
        return false;
      }
    } else {
      char status_str[64];
      parse_status(status, status_str, sizeof(status_str));

      LOGE("Expected SIGTRAP (event: EVENT_STOP), found: %s", status_str);

      (void)detach_tracee(pid, SIGCONT);

      return false;
    }
  } else {
    char status_str[64];
    parse_status(status, status_str, sizeof(status_str));

    LOGE("Expected SIGSTOP (event: EVENT_STOP), found: %s", status_str);

    (void)detach_tracee(pid, SIGCONT);

    return false;
  }

  return true;
}
