#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <string.h>
#include <errno.h>
#include <limits.h>

#include <inttypes.h>
#include <stdint.h>
#include <linux/limits.h>

#include <fcntl.h>
#include <link.h>
#include <signal.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <sys/stat.h>

#include "elf_util.h"

#include "utils.h"

ssize_t write_proc(int pid, uintptr_t remote_addr, const void *buf, size_t len) {
  LOGV("write to remote addr %" PRIxPTR " size %zu", remote_addr, len);

  struct iovec local = {
    .iov_base = (void *)buf,
    .iov_len = len
  };

  struct iovec remote = {
    .iov_base = (void *)remote_addr,
    .iov_len = len
  };

  ssize_t l = process_vm_writev(pid, &local, 1, &remote, 1, 0);
  if (l == -1) PLOGE("process_vm_writev");
  else if ((size_t)l != len) LOGW("not fully written: %zu, excepted %zu", l, len);

  return l;
}

ssize_t read_proc(int pid, uintptr_t remote_addr, void *buf, size_t len) {
  struct iovec local = {
    .iov_base = (void *)buf,
    .iov_len = len
  };

  struct iovec remote = {
    .iov_base = (void *)remote_addr,
    .iov_len = len
  };

  ssize_t l = process_vm_readv(pid, &local, 1, &remote, 1, 0);
  if (l == -1) PLOGE("process_vm_readv");
  else if ((size_t)l != len) LOGW("not fully read: %zu, excepted %zu", l, len);

  return l;
}

bool get_regs(int pid, struct user_regs_struct *regs) {
  #if defined(__x86_64__) || defined(__i386__)
    if (ptrace(PTRACE_GETREGS, pid, 0, regs) == -1) {
      PLOGE("getregs");

      return false;
    }
  #elif defined(__aarch64__) || defined(__arm__)
    struct iovec iov = {
      .iov_base = regs,
      .iov_len = sizeof(struct user_regs_struct),
    };

    if (ptrace(PTRACE_GETREGSET, pid, NT_PRSTATUS, &iov) == -1) {
      PLOGE("GETREGSET failed, trying GETREGS");

      if (ptrace(/* PTRACE_GETREGS */ 12, pid, 0, regs) == -1) {
        PLOGE("GETREGS");

        return false;
      }

      return true;
    }
  #endif

  return true;
}

bool set_regs(int pid, struct user_regs_struct *regs) {
  #if defined(__x86_64__) || defined(__i386__)
    if (ptrace(PTRACE_SETREGS, pid, 0, regs) == -1) {
      PLOGE("setregs");

      return false;
    }
  #elif defined(__aarch64__) || defined(__arm__)
    struct iovec iov = {
      .iov_base = regs,
      .iov_len = sizeof(struct user_regs_struct),
    };

    if (ptrace(PTRACE_SETREGSET, pid, NT_PRSTATUS, &iov) == -1) {
      PLOGE("SETREGSET failed, trying SETREGS");

      if (ptrace(/* PTRACE_SETREGS */ 13, pid, 0, regs) == -1) {
        PLOGE("SETREGS");

        return false;
      }

      return true;
    }
  #endif

  return true;
}

/* INFO: strrchr but without modifying the string */
const char *position_after(const char *str, const char needle) {
  const char *positioned = strrchr(str, needle);
  return positioned ? positioned + 1 : str;
}

void *find_module_return_addr(struct maps_info *map, const char *suffix) {
  for (size_t i = 0; i < map->length; i++) {
    const struct map_entry  *m = &map->maps[i];
    const char *file_name;

    if (!m->path || (m->perms & PROT_EXEC)) continue;

    file_name = position_after(m->path, '/');
    if (strlen(file_name) < strlen(suffix) || strncmp(file_name, suffix, strlen(suffix)) != 0) continue;

    return (void *)m->start;
  }

  return NULL;
}

void *find_module_base(struct maps_info *map, const char *file) {
  for (size_t i = 0; i < map->length; i++) {
    const struct map_entry  *m = &map->maps[i];
    if (!m->path || m->offset != 0) continue;
    if (strcmp(m->path, file) != 0) continue;

    return (void *)m->start;
  }

  return NULL;
}

void *find_func_addr(struct maps_info *local_info, struct maps_info *remote_info, const char *module, const char *func) {
  uint8_t *local_base = (uint8_t *)find_module_base(local_info, module);
  if (local_base == NULL) {
    LOGD("failed to find local base for module %s", module);

    return NULL;
  }

  uint8_t *remote_base = (uint8_t *)find_module_base(remote_info, module);
  if (remote_base == NULL) {
    LOGD("failed to find remote base for module %s", module);

    return NULL;
  }

  LOGD("found local base %p remote base %p", local_base, remote_base);

  ElfImg *mod = ElfImg_create(module, local_base);
  if (mod == NULL) {
    LOGW("failed to create elf img %s", module);

    return NULL;
  }

  uint8_t *sym = (uint8_t *)getSymbAddress(mod, func);
  if (sym == NULL) {
    LOGD("failed to find symbol %s in %s", func, module);

    ElfImg_destroy(mod);

    return NULL;
  }

  LOGD("found symbol %s in %s: %p", func, module, sym);

  uintptr_t addr = (uintptr_t)(sym - local_base) + (uintptr_t)remote_base;
  LOGD("addr %p", (void *)addr);

  ElfImg_destroy(mod);

  return (void *)addr;
}

void align_stack(struct user_regs_struct *regs, long preserve) {
  /* INFO: ~0xf is a negative value, and REG_SP is unsigned,
             so we must cast REG_SP to signed type before subtracting
             then cast back to unsigned type.
  */
  regs->REG_SP = (uintptr_t)((intptr_t)(regs->REG_SP - preserve) & ~0xf);
}

uintptr_t remote_call(int pid, struct user_regs_struct *regs, uintptr_t func_addr, uintptr_t return_addr, long *args, size_t args_size) {
  if (pid <= 0 || regs == NULL || func_addr == 0 || (args_size != 0 && args == NULL) ||
      args_size > (size_t)LONG_MAX / sizeof(long)) {
    errno = EINVAL;
    LOGE("invalid remote_call arguments");
    return 0;
  }

  struct user_regs_struct saved_regs = *regs;
  align_stack(regs, 0);

  LOGV("calling remote function %" PRIxPTR " args %zu", func_addr, args_size);

  for (size_t i = 0; i < args_size; i++) {
    LOGV("arg %p", (void *)args[i]);
  }

  #if defined(__x86_64__)
    if (args_size >= 1) regs->rdi = args[0];
    if (args_size >= 2) regs->rsi = args[1];
    if (args_size >= 3) regs->rdx = args[2];
    if (args_size >= 4) regs->rcx = args[3];
    if (args_size >= 5) regs->r8 = args[4];
    if (args_size >= 6) regs->r9 = args[5];
    if (args_size > 6) {
      size_t remain = (args_size - 6) * sizeof(long);
      align_stack(regs, (long)remain);

      if (write_proc(pid, (uintptr_t)regs->REG_SP, &args[6], remain) != (ssize_t)remain) {
        LOGE("failed to push x86_64 stack arguments");
        return 0;
      }
    }

    regs->REG_SP -= sizeof(long);
    if (write_proc(pid, (uintptr_t)regs->REG_SP, &return_addr, sizeof(return_addr)) != (ssize_t)sizeof(return_addr)) {
      LOGE("failed to write x86_64 return address");
      return 0;
    }
    regs->REG_IP = func_addr;
  #elif defined(__i386__)
    if (args_size > 0) {
      size_t remain = args_size * sizeof(long);
      align_stack(regs, (long)remain);

      if (write_proc(pid, (uintptr_t)regs->REG_SP, args, remain) != (ssize_t)remain) {
        LOGE("failed to push i386 stack arguments");
        return 0;
      }
    }

    regs->REG_SP -= sizeof(long);
    if (write_proc(pid, (uintptr_t)regs->REG_SP, &return_addr, sizeof(return_addr)) != (ssize_t)sizeof(return_addr)) {
      LOGE("failed to write i386 return address");
      return 0;
    }
    regs->REG_IP = func_addr;
  #elif defined(__aarch64__)
    for (size_t i = 0; i < args_size && i < 8; i++)
      regs->regs[i] = args[i];

    if (args_size > 8) {
      size_t remain = (args_size - 8) * sizeof(long);
      align_stack(regs, (long)remain);

      if (write_proc(pid, (uintptr_t)regs->REG_SP, &args[8], remain) != (ssize_t)remain) {
        LOGE("failed to push AArch64 stack arguments");
        return 0;
      }
    }

    regs->regs[30] = return_addr;
    regs->REG_IP = func_addr;
  #elif defined(__arm__)
    for (size_t i = 0; i < args_size && i < 4; i++)
      regs->uregs[i] = args[i];

    if (args_size > 4) {
      size_t remain = (args_size - 4) * sizeof(long);
      align_stack(regs, (long)remain);

      if (write_proc(pid, (uintptr_t)regs->REG_SP, &args[4], remain) != (ssize_t)remain) {
        LOGE("failed to push ARM stack arguments");
        return 0;
      }
    }

    regs->uregs[14] = return_addr;
    regs->REG_IP = func_addr;

    unsigned long CPSR_T_MASK = 1lu << 5;
    if ((regs->REG_IP & 1) != 0) {
      regs->REG_IP &= ~1;
      regs->uregs[16] |= CPSR_T_MASK;
    } else {
      regs->uregs[16] &= ~CPSR_T_MASK;
    }
  #endif

  if (!set_regs(pid, regs)) {
    LOGE("failed to set regs");
    return 0;
  }

  if (ptrace(PTRACE_CONT, pid, 0, 0) == -1) {
    PLOGE("PTRACE_CONT for remote call");
    *regs = saved_regs;
    if (!set_regs(pid, regs))
      LOGE("failed to restore registers after PTRACE_CONT failure");
    return 0;
  }

  int status = 0;
  wait_for_trace(pid, &status, __WALL);
  if (!WIFSTOPPED(status)) {
    char status_str[64];
    parse_status(status, status_str, sizeof(status_str));
    LOGE("tracee did not stop after remote call: %s", status_str);
    return 0;
  }

  if (!get_regs(pid, regs)) {
    LOGE("failed to get regs after call");
    return 0;
  }

  if (WSTOPSIG(status) == SIGSEGV) {
    if ((uintptr_t)regs->REG_IP != return_addr) {
      LOGE("wrong return addr %p", (void *)regs->REG_IP);
      return 0;
    }

    return regs->REG_RET;
  }

  char status_str[64];
  parse_status(status, status_str, sizeof(status_str));
  LOGE("stopped by other reason %s at addr %p", status_str, (void *)regs->REG_IP);
  return 0;
}

int fork_dont_care() {
  pid_t pid = fork();

  if (pid < 0) {
    PLOGE("fork 1");
    return -1;
  }

  if (pid == 0) {
    pid_t grandchild = fork();
    if (grandchild < 0) {
      PLOGE("fork 2");
      /* Never fall back into the monitor event loop in the intermediate child. */
      _exit(1);
    }

    if (grandchild > 0) _exit(0);
    return 0;
  }

  int status = 0;
  pid_t waited;
  do {
    waited = waitpid(pid, &status, __WALL);
  } while (waited == -1 && errno == EINTR);

  if (waited != pid) {
    PLOGE("waitpid forked tracer launcher");
    return -1;
  }

  if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    LOGE("tracer launcher exited abnormally (status=%d)", status);
    return -1;
  }

  return pid;
}

uintptr_t find_syscall_gadget(int pid, struct maps_info *remote_map) {
  /* INFO: Find a syscall instruction (svc #0 on aarch64, svc 0 on arm32,
           syscall on x86_64, int 0x80 on i386) in executable memory.
           We search vdso first as it's always present. */

  #if defined(__aarch64__)
    const uint32_t svc_insn = 0xD4000001; /* svc #0 */
    const size_t insn_size = 4;
    const uintptr_t insn_bias = 0;
  #elif defined(__arm__)
    const uint16_t thumb_svc_insn = 0xDF00;
    const uint32_t arm_svc_insn = 0xEF000000;
  #elif defined(__x86_64__)
    const uint16_t svc_insn = 0x050F; /* syscall */
    const size_t insn_size = 2;
    const uintptr_t insn_bias = 0;
  #elif defined(__i386__)
    const uint16_t svc_insn = 0x80CD; /* int 0x80 */
    const size_t insn_size = 2;
    const uintptr_t insn_bias = 0;
  #endif

  for (int pass = 0; pass < 2; pass++) {
    bool vdso_only = pass == 0;

    for (size_t i = 0; i < remote_map->length; i++) {
      const struct map_entry  *m = &remote_map->maps[i];
      bool is_vdso = m->path && strstr(m->path, "[vdso]") != NULL;
      size_t region_size = m->end - m->start;

      if (!(m->perms & PROT_EXEC) || is_vdso != vdso_only) continue;

      if (region_size > (vdso_only ? 0x10000 : 0x100000))
        region_size = vdso_only ? 0x10000 : 0x100000;

      uint8_t *buf = malloc(region_size);
      if (!buf) continue;

      if (read_proc(pid, m->start, buf, region_size) != (ssize_t)region_size) {
        free(buf);

        continue;
      }

      /* INFO: The binary, in ARM32, might contain either ARM or Thumb instructions
                 depending of how it was compiled. So, for safety, we included both
                 as possibilities for the syscall gadget. Thumb instruction set is
                 different, so take it in consideration too. */
      #ifdef __arm__
        for (size_t j = 0; j + sizeof(arm_svc_insn) <= region_size; j += sizeof(uint32_t)) {
          if (memcmp(buf + j, &arm_svc_insn, sizeof(arm_svc_insn)) != 0) continue;

          LOGD("found ARM syscall gadget in %s at offset 0x%zx", vdso_only ? "vdso" : (m->path ? m->path : "<anon>"), j);

          free(buf);

          return m->start + j;
        }

        for (size_t j = 0; j + sizeof(thumb_svc_insn) <= region_size; j += sizeof(uint16_t)) {
          if (memcmp(buf + j, &thumb_svc_insn, sizeof(thumb_svc_insn)) != 0) continue;

          LOGD("found Thumb syscall gadget in %s at offset 0x%zx", vdso_only ? "vdso" : (m->path ? m->path : "<anon>"), j);

          free(buf);

          return m->start + j + 1;
        }
      #else
        for (size_t j = 0; j + insn_size <= region_size; j += insn_size) {
          if (memcmp(buf + j, &svc_insn, insn_size) != 0) continue;

          uintptr_t addr = m->start + j + insn_bias;

          LOGD("found syscall gadget in %s at offset 0x%zx", vdso_only ? "vdso" : (m->path ? m->path : "<anon>"), j);

          free(buf);

          return addr;
        }
      #endif

      free(buf);
    }
  }

  LOGE("Failed to find syscall gadget in remote process");

  return 0;
}

#if defined(__aarch64__)
  #define TARGET_JUMP_SLOT R_AARCH64_JUMP_SLOT
#elif defined(__arm__)
  #define TARGET_JUMP_SLOT R_ARM_JUMP_SLOT
#elif defined(__x86_64__)
  #define TARGET_JUMP_SLOT R_X86_64_JUMP_SLOT
#elif defined(__i386__)
  #define TARGET_JUMP_SLOT R_386_JMP_SLOT
#endif

#if defined(__LP64__)
  #define ELFW_R_TYPE(info) ELF64_R_TYPE(info)
  #define ELFW_R_SYM(info)  ELF64_R_SYM(info)
  #define EXPECTED_ELFCLASS ELFCLASS64
#else
  #define ELFW_R_TYPE(info) ELF32_R_TYPE(info)
  #define ELFW_R_SYM(info)  ELF32_R_SYM(info)
  #define EXPECTED_ELFCLASS ELFCLASS32
#endif

static bool file_range_valid(off_t file_size, uint64_t offset, uint64_t length) {
  if (file_size < 0 || offset > (uint64_t)file_size) return false;
  return length <= (uint64_t)file_size - offset;
}

static bool elf_size_fits_size_t(ElfW(Xword) value) {
#if SIZE_MAX < UINT64_MAX
  return value <= SIZE_MAX;
#else
  (void)value;
  return true;
#endif
}

static bool elf_vaddr_to_off(const ElfW(Phdr) *phdr, int phnum,
                             ElfW(Addr) vaddr, size_t length,
                             off_t file_size, off_t *out_off) {
  for (int i = 0; i < phnum; i++) {
    if (phdr[i].p_type != PT_LOAD) continue;
    if (phdr[i].p_filesz > (ElfW(Xword))((ElfW(Addr))-1) - phdr[i].p_vaddr)
      continue;

    ElfW(Addr) seg_end = phdr[i].p_vaddr + phdr[i].p_filesz;
    if (vaddr < phdr[i].p_vaddr || vaddr > seg_end) continue;

    ElfW(Addr) delta = vaddr - phdr[i].p_vaddr;
    if (delta > phdr[i].p_filesz || (ElfW(Xword))length > phdr[i].p_filesz - delta)
      continue;
    if (phdr[i].p_offset > (ElfW(Off))((ElfW(Off))-1) - delta)
      continue;

    ElfW(Off) file_off = phdr[i].p_offset + delta;
    if (!file_range_valid(file_size, file_off, length) || file_off > (ElfW(Off))LLONG_MAX)
      continue;

    *out_off = (off_t)file_off;
    return true;
  }

  return false;
}

bool find_jump_slot_got_offset(const char *elf_path, const char *symbol, uintptr_t *out_bias, uintptr_t *out_got_off) {
  if (elf_path == NULL || symbol == NULL || symbol[0] == '\0' ||
      out_bias == NULL || out_got_off == NULL) {
    errno = EINVAL;
    return false;
  }

  int fd = open(elf_path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    PLOGE("open ELF %s", elf_path);
    return false;
  }

  bool found = false;
  struct stat st;
  ElfW(Ehdr) eh;
  ElfW(Phdr) *phdr = NULL;
  ElfW(Dyn) *dyn = NULL;

  if (fstat(fd, &st) != 0 || st.st_size < (off_t)sizeof(eh)) {
    LOGE("Failed to stat ELF %s", elf_path);
    goto cleanup;
  }

  if (pread(fd, &eh, sizeof(eh), 0) != (ssize_t)sizeof(eh)) {
    LOGE("Failed to read ELF header from %s", elf_path);
    goto cleanup;
  }

  bool machine_ok = false;
#if defined(__aarch64__)
  machine_ok = eh.e_machine == EM_AARCH64;
#elif defined(__arm__)
  machine_ok = eh.e_machine == EM_ARM;
#elif defined(__x86_64__)
  machine_ok = eh.e_machine == EM_X86_64;
#elif defined(__i386__)
  machine_ok = eh.e_machine == EM_386;
#endif

  if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 ||
      eh.e_ident[EI_CLASS] != EXPECTED_ELFCLASS ||
      eh.e_ident[EI_DATA] != ELFDATA2LSB ||
      eh.e_ident[EI_VERSION] != EV_CURRENT ||
      eh.e_version != EV_CURRENT ||
      (eh.e_type != ET_DYN && eh.e_type != ET_EXEC) ||
      !machine_ok ||
      eh.e_ehsize != sizeof(ElfW(Ehdr)) ||
      eh.e_phentsize != sizeof(ElfW(Phdr)) ||
      eh.e_phnum == 0 ||
      !file_range_valid(st.st_size, eh.e_phoff,
                        (uint64_t)eh.e_phnum * sizeof(ElfW(Phdr)))) {
    LOGE("Invalid ELF header or program-header range in %s", elf_path);
    goto cleanup;
  }

  size_t phdr_size = (size_t)eh.e_phnum * sizeof(ElfW(Phdr));
  phdr = calloc(eh.e_phnum, sizeof(ElfW(Phdr)));
  if (phdr == NULL) {
    LOGE("Failed to allocate program headers for %s", elf_path);
    goto cleanup;
  }

  if (pread(fd, phdr, phdr_size, (off_t)eh.e_phoff) != (ssize_t)phdr_size) {
    LOGE("Failed to read program headers from %s", elf_path);
    goto cleanup;
  }

  ElfW(Addr) min_vaddr = (ElfW(Addr))-1;
  ElfW(Addr) dyn_vaddr = 0;
  ElfW(Xword) dyn_size = 0;
  bool have_dynamic = false;

  for (int i = 0; i < eh.e_phnum; i++) {
    if (phdr[i].p_type == PT_LOAD && phdr[i].p_vaddr < min_vaddr)
      min_vaddr = phdr[i].p_vaddr;
    if (phdr[i].p_type == PT_DYNAMIC) {
      if (have_dynamic) {
        LOGE("Multiple PT_DYNAMIC segments in %s", elf_path);
        goto cleanup;
      }
      have_dynamic = true;
      dyn_vaddr = phdr[i].p_vaddr;
      dyn_size = phdr[i].p_filesz;
    }
  }

  if (!have_dynamic || dyn_size == 0 || dyn_size % sizeof(ElfW(Dyn)) != 0 ||
      min_vaddr == (ElfW(Addr))-1 ||
      !elf_size_fits_size_t(dyn_size)) {
    LOGE("Invalid PT_DYNAMIC or PT_LOAD segments in %s", elf_path);
    goto cleanup;
  }

  off_t dyn_off = 0;
  if (!elf_vaddr_to_off(phdr, eh.e_phnum, dyn_vaddr, (size_t)dyn_size, st.st_size, &dyn_off)) {
    LOGE("PT_DYNAMIC is outside file-backed PT_LOAD segments in %s", elf_path);
    goto cleanup;
  }

  size_t dyn_count = (size_t)(dyn_size / sizeof(ElfW(Dyn)));
  dyn = calloc(dyn_count, sizeof(ElfW(Dyn)));
  if (dyn == NULL) {
    LOGE("Failed to allocate dynamic section for %s", elf_path);
    goto cleanup;
  }

  if (pread(fd, dyn, (size_t)dyn_size, dyn_off) != (ssize_t)dyn_size) {
    LOGE("Failed to read dynamic section from %s", elf_path);
    goto cleanup;
  }

  ElfW(Addr) jmprel = 0, symtab = 0, strtab = 0;
  ElfW(Xword) pltrelsz = 0, strsz = 0;
  ElfW(Sxword) pltrel = 0;
  bool dyn_terminated = false;

  for (size_t i = 0; i < dyn_count; i++) {
    switch (dyn[i].d_tag) {
      case DT_NULL:
        dyn_terminated = true;
        i = dyn_count;
        break;
      case DT_JMPREL: jmprel = dyn[i].d_un.d_ptr; break;
      case DT_PLTRELSZ: pltrelsz = dyn[i].d_un.d_val; break;
      case DT_PLTREL: pltrel = dyn[i].d_un.d_val; break;
      case DT_SYMTAB: symtab = dyn[i].d_un.d_ptr; break;
      case DT_STRTAB: strtab = dyn[i].d_un.d_ptr; break;
      case DT_STRSZ: strsz = dyn[i].d_un.d_val; break;
      default: break;
    }
  }

  if (!dyn_terminated || !jmprel || !pltrelsz || !symtab || !strtab || !strsz ||
      (pltrel != DT_REL && pltrel != DT_RELA)) {
    LOGE("Missing or unterminated dynamic entries in %s", elf_path);
    goto cleanup;
  }

  size_t entsz = pltrel == DT_REL ? sizeof(ElfW(Rel)) : sizeof(ElfW(Rela));
  if (!elf_size_fits_size_t(pltrelsz) || pltrelsz % entsz != 0 ||
      !elf_size_fits_size_t(strsz)) {
    LOGE("Invalid relocation or string-table size in %s", elf_path);
    goto cleanup;
  }

  off_t rel_off = 0, strtab_off = 0;
  if (!elf_vaddr_to_off(phdr, eh.e_phnum, jmprel, (size_t)pltrelsz, st.st_size, &rel_off) ||
      !elf_vaddr_to_off(phdr, eh.e_phnum, strtab, (size_t)strsz, st.st_size, &strtab_off)) {
    LOGE("Dynamic table points outside file-backed PT_LOAD segments in %s", elf_path);
    goto cleanup;
  }

  size_t count = (size_t)pltrelsz / entsz;
  for (size_t i = 0; i < count; i++) {
    ElfW(Addr) r_offset = 0;
    ElfW(Xword) r_info = 0;

    if (pltrel == DT_REL) {
      ElfW(Rel) rel;
      off_t entry_off = rel_off + (off_t)(i * sizeof(rel));
      if (pread(fd, &rel, sizeof(rel), entry_off) != (ssize_t)sizeof(rel)) {
        LOGE("Failed to read REL entry %zu from %s", i, elf_path);
        goto cleanup;
      }
      r_offset = rel.r_offset;
      r_info = rel.r_info;
    } else {
      ElfW(Rela) rela;
      off_t entry_off = rel_off + (off_t)(i * sizeof(rela));
      if (pread(fd, &rela, sizeof(rela), entry_off) != (ssize_t)sizeof(rela)) {
        LOGE("Failed to read RELA entry %zu from %s", i, elf_path);
        goto cleanup;
      }
      r_offset = rela.r_offset;
      r_info = rela.r_info;
    }

    if (ELFW_R_TYPE(r_info) != TARGET_JUMP_SLOT) continue;

    ElfW(Word) sym_index = ELFW_R_SYM(r_info);
    if ((ElfW(Xword))sym_index > ((ElfW(Addr))-1 - symtab) / sizeof(ElfW(Sym))) {
      LOGE("Symbol index overflows address in %s", elf_path);
      goto cleanup;
    }

    ElfW(Addr) sym_vaddr = symtab + (ElfW(Addr))sym_index * sizeof(ElfW(Sym));
    off_t sym_off = 0;
    if (!elf_vaddr_to_off(phdr, eh.e_phnum, sym_vaddr, sizeof(ElfW(Sym)), st.st_size, &sym_off)) {
      LOGE("Symbol index %u is outside file-backed PT_LOAD segments in %s", (unsigned)sym_index, elf_path);
      goto cleanup;
    }

    ElfW(Sym) sym;
    if (pread(fd, &sym, sizeof(sym), sym_off) != (ssize_t)sizeof(sym)) {
      LOGE("Failed to read symbol %u from %s", (unsigned)sym_index, elf_path);
      goto cleanup;
    }

    if (sym.st_name == 0 || sym.st_name >= strsz) continue;

    size_t name_capacity = (size_t)(strsz - sym.st_name);
    if (name_capacity > 127) name_capacity = 127;
    off_t name_off = strtab_off + (off_t)sym.st_name;
    if (!file_range_valid(st.st_size, (uint64_t)name_off, name_capacity)) {
      LOGE("Symbol name is outside the ELF file in %s", elf_path);
      goto cleanup;
    }

    char name[128] = { 0 };
    ssize_t name_read = pread(fd, name, name_capacity, name_off);
    if (name_read != (ssize_t)name_capacity) {
      LOGE("Failed to read symbol name from %s", elf_path);
      goto cleanup;
    }

    if (memchr(name, '\0', (size_t)name_read) == NULL) continue;
    if (strcmp(name, symbol) != 0) continue;

    *out_bias = (uintptr_t)min_vaddr;
    *out_got_off = (uintptr_t)r_offset;
    found = true;
    break;
  }

cleanup:
  free(dyn);
  free(phdr);
  close(fd);
  return found;
}

bool wait_linker_ready(int pid, uintptr_t *out_libc_init_resolved, uintptr_t *out_libc_init_got_slot) {
  if (pid <= 0 || out_libc_init_resolved == NULL || out_libc_init_got_slot == NULL) {
    errno = EINVAL;
    LOGE("Invalid wait_linker_ready arguments");
    return false;
  }

  *out_libc_init_resolved = 0;
  *out_libc_init_got_slot = 0;

  char pid_str[11];
  int pid_len = snprintf(pid_str, sizeof(pid_str), "%d", pid);
  if (pid_len < 0 || (size_t)pid_len >= sizeof(pid_str)) {
    LOGE("Failed to format pid %d", pid);
    return false;
  }

  struct maps_info *remote_map = parse_maps(pid_str);
  if (!remote_map) {
    LOGE("Failed to parse remote maps for pid %d", pid);
    return false;
  }

  bool found_app_process = false;
  for (size_t i = 0; i < remote_map->length; i++) {
    const struct map_entry *m = &remote_map->maps[i];
    if (!m->path || m->offset != 0 || !strstr(m->path, "app_process")) continue;

    uintptr_t bias = 0, got_off = 0;
    if (!find_jump_slot_got_offset(m->path, "__libc_init", &bias, &got_off)) {
      LOGD("Failed to find __libc_init in JMPREL of '%s'", m->path);
      free_maps(remote_map);
      return false;
    }

    uintptr_t map_start = (uintptr_t)m->start;
    if (map_start < bias || got_off > UINTPTR_MAX - (map_start - bias)) {
      LOGE("Invalid __libc_init GOT address for '%s'", m->path);
      free_maps(remote_map);
      return false;
    }

    *out_libc_init_got_slot = (map_start - bias) + got_off;
    found_app_process = true;
    break;
  }

  free_maps(remote_map);

  if (!found_app_process || *out_libc_init_got_slot == 0) {
    LOGE("No app_process ELF with a valid __libc_init GOT slot found for pid %d", pid);
    return false;
  }

  uintptr_t initial_value = 0;
  if (read_proc(pid, *out_libc_init_got_slot, &initial_value, sizeof(initial_value)) != sizeof(initial_value)) {
    LOGE("Failed to read initial value of __libc_init GOT slot at 0x%" PRIxPTR, *out_libc_init_got_slot);

    return false;
  }

  /* INFO: Loop till linker changes the value (resolves the symbol) */
  while (1) {
    uintptr_t current_value = 0;
    if (read_proc(pid, *out_libc_init_got_slot, &current_value, sizeof(current_value)) != sizeof(current_value)) {
      LOGE("Failed to read current value of __libc_init GOT slot at 0x%" PRIxPTR, *out_libc_init_got_slot);

      return false;
    }

    /* INFO: If value changed, linker has resolved the symbol */
    if (current_value != initial_value) {
      *out_libc_init_resolved = current_value;

      LOGI("Resolved __libc_init (0x%" PRIxPTR " -> 0x%" PRIxPTR ", pid %d)", initial_value, current_value, pid);

      return true;
    }

    /* INFO: Step to the next syscall */
    if (ptrace(PTRACE_SYSCALL, pid, 0, 0) == -1) {
      PLOGE("ptrace PTRACE_SYSCALL");

      return false;
    }

    int status = 0;
    if (!wait_for_ptrace_syscall_stop(pid, &status)) {
      LOGE("wait_for_ptrace_syscall_stop failed");

      return false;
    }
  }
}

bool ptrace_poke_uintptr(pid_t pid, uintptr_t addr, uintptr_t value) {
  uintptr_t word_size = sizeof(unsigned long);
  uintptr_t word_mask = word_size - 1;
  uintptr_t aligned = addr & ~word_mask;

  if ((addr & word_mask) == 0) {
    errno = 0;
    if (ptrace(PTRACE_POKEDATA, pid, (void *)aligned, (void *)value) == -1 && errno != 0) {
      PLOGE("ptrace pokedata at 0x%" PRIxPTR, addr);

      return false;
    }

    return true;
  }

  /* Handle unaligned fallback if address is not word-aligned */
  uintptr_t shift = (addr & word_mask) * 8;
  errno = 0;
  unsigned long data = (unsigned long)ptrace(PTRACE_PEEKDATA, pid, (void *)aligned, 0);
  if (errno != 0) {
    PLOGE("ptrace peekdata at 0x%" PRIxPTR, addr);

    return false;
  }

  unsigned long mask = ~(((unsigned long)~0ULL >> ((sizeof(unsigned long) - sizeof(uintptr_t)) * 8)) << shift);
  unsigned long patched = (data & mask) | ((unsigned long)value << shift);

  if (ptrace(PTRACE_POKEDATA, pid, (void *)aligned, (void *)patched) == -1) {
    PLOGE("ptrace pokedata at 0x%" PRIxPTR, addr);

    return false;
  }

  return true;
}

#ifdef __aarch64__
  #define AARCH64_PSTATE_BTYPE_MASK (3ull << 10)
#endif

bool wait_for_ptrace_syscall_stop(int pid, int *status) {
  int step_retries = 0;
  while (1) {
    pid_t waited = waitpid(pid, status, __WALL);
    if (waited == -1) {
      if (errno == EINTR) continue;

      PLOGE("waitpid");

      return false;
    }

    if (waited != pid) continue;

    if (!WIFSTOPPED(*status)) {
      char status_str[64];
      parse_status(*status, status_str, sizeof(status_str));
      LOGE("Remote syscall stop is not ptrace-stop: %s", status_str);

      return false;
    }

    int stop_sig = WSTOPSIG(*status);
    int stop_event = (*status >> 16) & 0xff;
    bool is_syscall_stop = stop_event == 0 && (stop_sig == SIGTRAP || stop_sig == (SIGTRAP | 0x80));

    if ((stop_sig == SIGSTOP || stop_sig == SIGTRAP) && stop_event == PTRACE_EVENT_STOP) {
      if (step_retries++ >= 4) {
        char status_str[64];
        parse_status(*status, status_str, sizeof(status_str));
        LOGE("Remote syscall stuck in ptrace-stop: %s", status_str);

        return false;
      }

      LOGV("Remote syscall got pending ptrace-stop, retrying (retry %d)", step_retries);

      if (ptrace(PTRACE_SYSCALL, pid, 0, 0) == -1) {
        PLOGE("PTRACE_SYSCALL retry");

        return false;
      }

      continue;
    }

    if (is_syscall_stop) return true;

    char status_str[64];
    parse_status(*status, status_str, sizeof(status_str));
    LOGE("Remote syscall unexpected stop: %s", status_str);

    return false;
  }
}

long remote_syscall(int pid, struct user_regs_struct *regs, uintptr_t syscall_gadget, long sysnr, long *args, size_t args_size) {
  LOGV("Remote syscall %ld args %zu at gadget %p", sysnr, args_size, (void *)syscall_gadget);

  long ret = -1;

  /* Save tracee's current register state (all architectures) */
  struct user_regs_struct saved_regs;
  if (!get_regs(pid, &saved_regs)) {
    LOGE("Failed to get regs for save");

    return -1;
  }

  /* Use *regs as scratch for syscall setup */
  #if defined(__aarch64__)
    /* x8 = syscall number, x0-x5 = args */
    regs->regs[8] = sysnr;
    for (size_t i = 0; i < 6; i++) {
      regs->regs[i] = 0;
    }
    for (size_t i = 0; i < args_size && i < 6; i++) {
      regs->regs[i] = args[i];
    }
    regs->REG_IP = syscall_gadget;
    /* INFO: BTYPE so stepping the aarch64 vDSO svc will be accepted by the CPU */
    regs->pstate &= ~AARCH64_PSTATE_BTYPE_MASK;
  #elif defined(__arm__)
    /* r7 = syscall number, r0-r5 = args */
    regs->uregs[7] = sysnr;
    for (size_t i = 0; i < 6; i++) {
      regs->uregs[i] = 0;
    }
    for (size_t i = 0; i < args_size && i < 6; i++) {
      regs->uregs[i] = args[i];
    }
    regs->REG_IP = syscall_gadget;

    /* INFO: Handle Thumb mode */
    unsigned long CPSR_T_MASK = 1lu << 5;
    if ((syscall_gadget & 1) != 0) {
      regs->REG_IP = syscall_gadget & ~(uintptr_t)1;
      regs->uregs[16] |= CPSR_T_MASK;
    } else {
      regs->uregs[16] &= ~CPSR_T_MASK;
    }
  #elif defined(__x86_64__)
    /* rax = syscall number, rdi,rsi,rdx,r10,r8,r9 = args */
    regs->REG_SYSNR = sysnr;
    regs->rax = sysnr;
    regs->rdi = 0;
    regs->rsi = 0;
    regs->rdx = 0;
    regs->r10 = 0;
    regs->r8 = 0;
    regs->r9 = 0;

    if (args_size >= 1) regs->rdi = args[0];
    if (args_size >= 2) regs->rsi = args[1];
    if (args_size >= 3) regs->rdx = args[2];
    if (args_size >= 4) regs->r10 = args[3];
    if (args_size >= 5) regs->r8 = args[4];
    if (args_size >= 6) regs->r9 = args[5];
    regs->REG_IP = syscall_gadget;
  #elif defined(__i386__)
    /* eax = syscall number, ebx,ecx,edx,esi,edi,ebp = args */
    regs->REG_SYSNR = sysnr;
    regs->eax = sysnr;
    regs->ebx = 0;
    regs->ecx = 0;
    regs->edx = 0;
    regs->esi = 0;
    regs->edi = 0;
    regs->ebp = 0;

    if (args_size >= 1) regs->ebx = args[0];
    if (args_size >= 2) regs->ecx = args[1];
    if (args_size >= 3) regs->edx = args[2];
    if (args_size >= 4) regs->esi = args[3];
    if (args_size >= 5) regs->edi = args[4];
    if (args_size >= 6) regs->ebp = args[5];
    regs->REG_IP = syscall_gadget;
  #endif

  if (!set_regs(pid, regs)) {
    LOGE("Failed to set regs for syscall");

    goto restore_regs;
  }

  /* INFO: We must perform this code twice. The first time is to step into the syscall entry,
             and the second time is to step out of the syscall exit. */
  for (int i = 0; i < 2; i++) {
    if (ptrace(PTRACE_SYSCALL, pid, 0, 0) == -1) {
      PLOGE("PTRACE_SYSCALL");

      ret = -1;
      goto restore_regs;
    }

    int status;
    if (!wait_for_ptrace_syscall_stop(pid, &status)) goto restore_regs;

    if (i == 0)
      LOGV("Remote syscall %ld got PTRACE_SYSCALL entry-stop, continuing to exit-stop", sysnr);
  }

  if (!get_regs(pid, regs)) {
    LOGE("Failed to get regs after PTRACE_SYSCALL");

    ret = -1;
    goto restore_regs;
  }

  ret = (long)regs->REG_RET;

  LOGV("Remote syscall %ld succeeded: %ld", sysnr, ret);

  restore_regs:
    *regs = saved_regs;
    if (!set_regs(pid, regs)) LOGE("Failed to restore regs after syscall");

    return ret;
}

void tracee_skip_syscall(int pid) {
  struct user_regs_struct regs;
  if (!get_regs(pid, &regs)) {
    LOGE("Failed to get seccomp regs");

    exit(1);
  }

  regs.REG_SYSNR = -1;
  if (!set_regs(pid, &regs)) {
    LOGE("Failed to set seccomp regs");

    exit(1);
  }

  /* INFO: It might not work, don't check for error */
  #if defined(__aarch64__)
    int sysnr = -1;
    struct iovec iov = {
      .iov_base = &sysnr,
      .iov_len = sizeof(int),
    };
    ptrace(PTRACE_SETREGSET, pid, NT_ARM_SYSTEM_CALL, &iov);
  #elif defined(__arm__)
    ptrace(PTRACE_SET_SYSCALL, pid, 0, (void *) -1);
  #endif
}

void wait_for_trace(int pid, int *status, int flags) {
  while (1) {
    pid_t result = waitpid(pid, status, flags);
    if (result == -1) {
      if (errno == EINTR) continue;

      PLOGE("wait %d failed", pid);
      /* INFO: Allow the caller can detect the failure */
      *status = 255 << 8; /* INFO: WIFEXITED, WEXITSTATUS=255 */

      return;
    }

    /* INFO: We'll fork there. This will signal SIGCHLD. We just ignore and continue
               to avoid blocking/not continuing. */
    if (WIFSTOPPED(*status) && WSTOPSIG(*status) == SIGCHLD) {
      LOGI("process %d stopped by SIGCHLD, continue", pid);

      ptrace(PTRACE_CONT, pid, 0, 0);

      continue;
    } else if (*status >> 8 == (SIGTRAP | (PTRACE_EVENT_SECCOMP << 8))) {
      tracee_skip_syscall(pid);

      ptrace(PTRACE_CONT, pid, 0, 0);

      continue;
    } else if (!WIFSTOPPED(*status)) {
      char status_str[64];
      parse_status(*status, status_str, sizeof(status_str));

      LOGE("process %d not stopped for trace: %s", pid, status_str);

      /* INFO: Return the status to the caller instead of killing the tracer */
      return;
    }

    return;
  }
}

void parse_status(int status, char *buf, size_t len) {
  snprintf(buf, len, "0x%x ", status);

  if (WIFEXITED(status)) {
    snprintf(buf + strlen(buf), len - strlen(buf), "exited with %d", WEXITSTATUS(status));
  } else if (WIFSIGNALED(status)) {
    snprintf(buf + strlen(buf), len - strlen(buf), "signaled with %s(%d)", sigabbrev_np(WTERMSIG(status)), WTERMSIG(status));
  } else if (WIFSTOPPED(status)) {
    int stop_sig = WSTOPSIG(status);
    snprintf(buf + strlen(buf), len - strlen(buf), "stopped by signal %s (event: %s)", sigabbrev_np(stop_sig), parse_ptrace_event(status));
  } else {
    snprintf(buf + strlen(buf), len - strlen(buf), "unknown");
  }
}

int get_program(int pid, char *buf, size_t size) {
  char path[PATH_MAX];
  snprintf(path, sizeof(path), "/proc/%d/exe", pid);

  ssize_t sz = readlink(path, buf, size);
  if (sz == -1) {
    PLOGE("readlink /proc/%d/exe", pid);

    return -1;
  }

  if ((size_t)sz >= size) {
    LOGW("Program path truncated (%zd >= %zu)", sz, size);

    sz = size - 1;
  }

  buf[sz] = '\0';

  return 0;
}
