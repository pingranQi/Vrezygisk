/* INFO: Remote CSOLoader, part of CSOLoader. Follows the same licensing
           as the original one (CSOLoader project).
*/

#include "remote_csoloader.h"

#include <stdlib.h>
#include <inttypes.h>
#include <string.h>

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <elf.h>
#include <link.h>
#include <sys/syscall.h>

#undef SYS_mmap
#define SYS_mmap LP_SELECT(__NR_mmap2, __NR_mmap)

#include "socket_utils.h"
#include "elf_image_validation.h"
#include "vex_relr_decoder.h"
#include "vex_aps2_decoder.h"
#include "vex_elf_version.h"

#ifndef DT_RELR
  #define DT_RELR 36
#endif
#ifndef DT_RELRSZ
  #define DT_RELRSZ 35
#endif
#ifndef DT_RELRENT
  #define DT_RELRENT 37
#endif
#ifndef DT_ANDROID_RELR
  #define DT_ANDROID_RELR 0x6fffe000
#endif
#ifndef DT_ANDROID_RELRSZ
  #define DT_ANDROID_RELRSZ 0x6fffe001
#endif
#ifndef DT_ANDROID_RELRENT
  #define DT_ANDROID_RELRENT 0x6fffe003
#endif
#ifndef DT_ANDROID_REL
  #define DT_ANDROID_REL 0x6000000f
#endif
#ifndef DT_ANDROID_RELSZ
  #define DT_ANDROID_RELSZ 0x60000010
#endif
#ifndef DT_ANDROID_RELA
  #define DT_ANDROID_RELA 0x60000011
#endif
#ifndef DT_ANDROID_RELASZ
  #define DT_ANDROID_RELASZ 0x60000012
#endif

#ifndef DT_VERSYM
  #define DT_VERSYM 0x6ffffff0
#endif
#ifndef DT_VERDEF
  #define DT_VERDEF 0x6ffffffc
#endif
#ifndef DT_VERDEFNUM
  #define DT_VERDEFNUM 0x6ffffffd
#endif
#ifndef DT_VERNEED
  #define DT_VERNEED 0x6ffffffe
#endif
#ifndef DT_VERNEEDNUM
  #define DT_VERNEEDNUM 0x6fffffff
#endif
#ifndef DT_TLSDESC_PLT
  #define DT_TLSDESC_PLT 0x6ffffef6
#endif
#ifndef DT_TLSDESC_GOT
  #define DT_TLSDESC_GOT 0x6ffffef7
#endif
#ifndef DF_STATIC_TLS
  #define DF_STATIC_TLS 0x10
#endif

#ifndef DT_INIT
  #define DT_INIT 12
#endif
#ifndef DT_INIT_ARRAY
  #define DT_INIT_ARRAY 25
#endif
#ifndef DT_INIT_ARRAYSZ
  #define DT_INIT_ARRAYSZ 27
#endif


#ifndef ALIGN_DOWN
  #define ALIGN_DOWN(x, a) ((x) & ~((a)-1))
#endif
#ifndef ALIGN_UP
  #define ALIGN_UP(x, a) (((x) + ((a)-1)) & ~((size_t)(a)-1))
#endif

static uintptr_t page_start(uintptr_t addr, size_t page_size) {
  return ALIGN_DOWN(addr, page_size);
}

static uintptr_t page_end(uintptr_t addr, size_t page_size) {
  return ALIGN_DOWN(addr + page_size - 1, page_size);
}

/* Raw Linux syscalls return -errno in [-4095, -1], not only -1. */
static bool is_remote_syscall_err(long ret) {
  return ret < 0 && ret >= -4095;
}

/* Release a partially built remote image on every loader failure path. */
static void cleanup_remote_mapping(int pid, struct user_regs_struct *regs,
                                   uintptr_t syscall_gadget, uintptr_t remote_base,
                                   size_t map_size, long remote_fd) {
  long args[2];
  if (remote_fd >= 0) {
    args[0] = remote_fd;
    remote_syscall(pid, regs, syscall_gadget, SYS_close, args, 1);
  }
  if (remote_base != 0) {
    args[0] = (long)remote_base;
    args[1] = (long)map_size;
    remote_syscall(pid, regs, syscall_gadget, SYS_munmap, args, 2);
  }
}

static long remote_mmap_offset_arg(off_t file_offset, size_t page_size) {
  /* INFO: mmap2 needs the offset in page units, unlike mmap */
  #ifdef __LP64__
    (void) page_size;

    return file_offset;
  #else
    return (long)(file_offset / (off_t)page_size);
  #endif
}


/* Zero a remote range while the new mapping is temporarily writable. */
static bool zero_remote_range(int pid, uintptr_t address, size_t length) {
  if (length == 0) return true;
  void *zeros = calloc(1, length);
  if (!zeros) return false;
  ssize_t written = write_proc(pid, address, zeros, length);
  free(zeros);
  return written == (ssize_t)length;
}

/* Apply PT_GNU_RELRO after relocations and before ELF constructors. */
static bool protect_remote_gnu_relro(int pid, struct user_regs_struct *regs,
                                     uintptr_t syscall_gadget,
                                     const ElfW(Phdr) *phdr, size_t phnum,
                                     uintptr_t load_bias, size_t page_size) {
  for (size_t i = 0; i < phnum; ++i) {
    if (phdr[i].p_type != PT_GNU_RELRO || phdr[i].p_memsz == 0) continue;

    uint64_t relro_begin = 0, relro_end = 0;
    if (!vex_elf_page_range_u64((uint64_t)phdr[i].p_vaddr,
                                (uint64_t)phdr[i].p_memsz,
                                (uint64_t)page_size,
                                &relro_begin, &relro_end) ||
        relro_begin > UINTPTR_MAX - load_bias ||
        relro_end > UINTPTR_MAX - load_bias)
      return false;

    uintptr_t address = load_bias + (uintptr_t)relro_begin;
    uintptr_t end = load_bias + (uintptr_t)relro_end;
    if (end <= address) return false;

    long args[3] = {
      (long)address,
      (long)(end - address),
      PROT_READ
    };
    long ret = remote_syscall(pid, regs, syscall_gadget, SYS_mprotect, args, 3);
    if (is_remote_syscall_err(ret)) {
      LOGE("Failed to protect PT_GNU_RELRO[%zu] at %p: %ld",
           i, (void *)address, ret);
      return false;
    }
  }
  return true;
}
/* INFO: Parse ELF headers and compute the total mapping size for PT_LOAD segments. */
static bool compute_load_layout(int fd, size_t page_size, ElfW(Ehdr) *eh,
                                ElfW(Phdr) **out_phdr, ElfW(Addr) *out_min_vaddr,
                                size_t *out_map_size) {
  struct stat st;
  if (fstat(fd, &st) != 0 || st.st_size <= 0) {
    LOGE("Failed to stat ELF image");
    return false;
  }

  if (!read_loop_offset(fd, eh, sizeof(*eh), 0)) {
    LOGE("Failed to read ELF header");
    return false;
  }

  /* Bound the program-header allocation before reading untrusted e_phnum/e_phoff. */
  if (eh->e_phnum == 0 || eh->e_phnum > VEX_ELF_MAX_PHDRS ||
      eh->e_phentsize != sizeof(ElfW(Phdr))) {
    LOGE("Invalid ELF program-header dimensions");
    return false;
  }

  size_t phdr_sz = (size_t)eh->e_phnum * sizeof(ElfW(Phdr));
  if (!vex_elf_range_u64((uint64_t)st.st_size, (uint64_t)eh->e_phoff,
                         (uint64_t)phdr_sz)) {
    LOGE("ELF program-header table exceeds file bounds");
    return false;
  }

  ElfW(Phdr) *phdr = (ElfW(Phdr) *)malloc(phdr_sz);
  if (!phdr) {
    LOGE("Failed to allocate memory for program headers");
    return false;
  }

  if (!read_loop_offset(fd, phdr, phdr_sz, (off_t)eh->e_phoff)) {
    LOGE("Failed to read program headers");
    free(phdr);
    return false;
  }

  if (vex_elf_has_pt_tls(phdr, eh->e_phnum)) {
    LOGE("PT_TLS is unsupported: this mapper does not register TLS modules");
    free(phdr);
    return false;
  }

  if (!vex_elf_validate_layout(eh, phdr, (uint64_t)st.st_size, page_size,
                               out_min_vaddr, out_map_size)) {
    LOGE("ELF image layout is malformed or unsupported");
    free(phdr);
    return false;
  }

  *out_phdr = phdr;
  return true;
}

/* INFO: Convert a virtual address to file offset using PT_LOAD segment mapping. */
static bool vaddr_range_to_offset(const ElfW(Phdr) *phdr, size_t phnum,
                                  ElfW(Addr) vaddr, size_t size, off_t *out_off) {
  for (size_t i = 0; i < phnum; ++i) {
    if (phdr[i].p_type != PT_LOAD || vaddr < phdr[i].p_vaddr) continue;
    uint64_t delta = (uint64_t)vaddr - (uint64_t)phdr[i].p_vaddr;
    if ((uint64_t)phdr[i].p_offset > (uint64_t)INT64_MAX ||
        !vex_elf_range_u64((uint64_t)phdr[i].p_filesz, delta, (uint64_t)size) ||
        delta > (uint64_t)INT64_MAX - (uint64_t)phdr[i].p_offset)
      continue;
    *out_off = (off_t)((uint64_t)phdr[i].p_offset + delta);
    return true;
  }
  LOGE("ELF virtual range 0x%" PRIxPTR "+0x%zx is not file-backed",
       (uintptr_t)vaddr, size);
  return false;
}

static bool vaddr_available_to_offset(const ElfW(Phdr) *phdr, size_t phnum,
                                      ElfW(Addr) vaddr, off_t *out_off,
                                      size_t *out_available) {
  for (size_t i = 0; i < phnum; ++i) {
    if (phdr[i].p_type != PT_LOAD || vaddr < phdr[i].p_vaddr) continue;
    uint64_t delta = (uint64_t)vaddr - (uint64_t)phdr[i].p_vaddr;
    if (delta >= (uint64_t)phdr[i].p_filesz ||
        (uint64_t)phdr[i].p_offset > (uint64_t)INT64_MAX ||
        delta > (uint64_t)INT64_MAX - (uint64_t)phdr[i].p_offset) continue;
    uint64_t available = (uint64_t)phdr[i].p_filesz - delta;
    if (available > SIZE_MAX) continue;
    *out_off = (off_t)((uint64_t)phdr[i].p_offset + delta);
    *out_available = (size_t)available;
    return true;
  }
  return false;
}

/* INFO: Find the full path of a loaded module by its soname in remote maps. */
static const char *find_remote_module_path(struct maps_info *remote_map, const char *soname) {
  for (size_t i = 0; i < remote_map->length; i++) {
    const struct map_entry *m = &remote_map->maps[i];

    if (!m->path) continue;
    if (m->offset != 0) continue;

    const char *filename = position_after(m->path, '/');
    if (!filename) filename = m->path;

    if (strcmp(filename, soname) == 0) return m->path;
  }

  return NULL;
}

struct elf_dyn_info {
  off_t dyn_off;
  size_t dyn_sz;

  off_t symtab_off;
  off_t strtab_off;
  off_t rel_off;
  size_t rel_sz;
  off_t rela_off;
  size_t rela_sz;
  off_t jmprel_off;
  size_t jmprel_sz;
  off_t relr_off;
  size_t relr_sz;
  off_t android_rel_off;
  size_t android_rel_sz;
  off_t android_rela_off;
  size_t android_rela_sz;
  int pltrel_type;

  ElfW(Addr) init_vaddr;
  ElfW(Addr) init_array_vaddr;
  size_t init_array_sz;

  size_t syment;
  size_t strsz;
  size_t nsyms;
  off_t versym_off;
  size_t versym_sz;
  off_t verneed_off;
  size_t verneed_sz;
  size_t verneed_count;
  off_t verdef_off;
  size_t verdef_sz;
  size_t verdef_count;
  uint8_t *verneed_indices;
  uint8_t *verdef_indices;

  char *strtab;
  size_t needed_count;
  size_t *needed_str_offsets;
};

static void elf_dyn_info_destroy(struct elf_dyn_info *info) {
  if (!info) return;

  free(info->strtab);
  free(info->needed_str_offsets);
  free(info->verneed_indices);
  free(info->verdef_indices);
  memset(info, 0, sizeof(*info));
}

/* INFO: Parse PT_DYNAMIC and extract relocation/symbol table info. */
static bool elf_load_dyn_info(int fd, const ElfW(Ehdr) *eh, const ElfW(Phdr) *phdr, struct elf_dyn_info *out) {
  memset(out, 0, sizeof(*out));
  out->pltrel_type = 0;

  ElfW(Dyn) *dyn = NULL;
  size_t *needed_str_offsets = NULL;
  bool success = false;

  /* INFO: Find PT_DYNAMIC segment */
  const ElfW(Phdr) *dyn_phdr = NULL;
  for (int i = 0; i < eh->e_phnum; i++) {
    if (phdr[i].p_type != PT_DYNAMIC) continue;

    dyn_phdr = &phdr[i];

    break;
  }

  if (!dyn_phdr || dyn_phdr->p_filesz == 0) {
    LOGE("Failed to find PT_DYNAMIC");

    return false;
  }

  out->dyn_off = (off_t)dyn_phdr->p_offset;
  out->dyn_sz = (size_t)dyn_phdr->p_filesz;

  if (out->dyn_sz % sizeof(ElfW(Dyn)) != 0 ||
      out->dyn_sz / sizeof(ElfW(Dyn)) > 65536) {
    LOGE("PT_DYNAMIC has invalid size");
    return false;
  }
  size_t dyn_count = out->dyn_sz / sizeof(ElfW(Dyn));
  if (dyn_count == 0) return false;

  dyn = (ElfW(Dyn) *)calloc(dyn_count, sizeof(ElfW(Dyn)));
  if (!dyn) {
    LOGE("Failed to allocate memory for dynamic entries");

    return false;
  }

  if (!read_loop_offset(fd, dyn, dyn_count * sizeof(ElfW(Dyn)), out->dyn_off)) {
    LOGE("Failed to read dynamic entries");

    goto cleanup;
  }

  ElfW(Addr) symtab_vaddr = 0;
  ElfW(Addr) strtab_vaddr = 0;
  ElfW(Addr) gnu_hash_vaddr = 0;
  ElfW(Addr) sysv_hash_vaddr = 0;
  ElfW(Addr) rel_vaddr = 0;
  ElfW(Addr) rela_vaddr = 0;
  ElfW(Addr) jmprel_vaddr = 0;
  size_t rel_sz = 0;
  size_t rela_sz = 0;
  size_t jmprel_sz = 0;
  ElfW(Addr) relr_vaddr = 0;
  size_t relr_sz = 0;
  size_t relr_ent = sizeof(ElfW(Addr));
  ElfW(Addr) android_rel_vaddr = 0, android_rela_vaddr = 0;
  size_t android_rel_sz = 0, android_rela_sz = 0;
  bool seen_relr_ptr = false, seen_relr_size = false, seen_relr_ent = false;
  bool seen_android_rel_ptr = false, seen_android_rel_size = false;
  bool seen_android_rela_ptr = false, seen_android_rela_size = false;
  size_t strsz = 0;
  size_t syment = 0;
  ElfW(Addr) versym_vaddr = 0, verneed_vaddr = 0, verdef_vaddr = 0;
  size_t verneed_count = 0, verdef_count = 0;
  bool seen_versym = false, seen_verneed = false, seen_verneed_count = false;
  bool seen_verdef = false, seen_verdef_count = false;
  /* Singleton DT_* tags must not silently use last-one-wins semantics. */
  bool seen_symtab = false, seen_strtab = false, seen_strsz = false, seen_syment = false;
  bool seen_rel = false, seen_relsz = false, seen_relent = false;
  bool seen_rela = false, seen_relasz = false, seen_relaent = false;
  size_t relent = 0, relaent = 0;
  bool seen_jmprel = false, seen_pltrelsz = false, seen_pltrel = false;
  bool seen_gnu_hash = false, seen_sysv_hash = false;
  bool seen_init = false, seen_init_array = false, seen_init_arraysz = false;
  bool seen_flags = false;

  size_t needed_count = 0;
  for (size_t i = 0; i < dyn_count; i++) {
    if (dyn[i].d_tag == DT_NEEDED) needed_count++;
    if (dyn[i].d_tag == DT_NULL) break;
  }

  if (needed_count) {
    needed_str_offsets = (size_t *)calloc(needed_count, sizeof(size_t));
    if (!needed_str_offsets) {
      LOGE("Failed to allocate memory for DT_NEEDED offsets");

      goto cleanup;
    }
  }

  size_t needed_i = 0;
  for (size_t i = 0; i < dyn_count; i++) {
    uintptr_t tag = (uintptr_t)dyn[i].d_tag;
    switch (tag) {
      case DT_SYMTAB:
        if (seen_symtab) goto cleanup;
        seen_symtab = true; symtab_vaddr = (ElfW(Addr))dyn[i].d_un.d_ptr; break;
      case DT_STRTAB:
        if (seen_strtab) goto cleanup;
        seen_strtab = true; strtab_vaddr = (ElfW(Addr))dyn[i].d_un.d_ptr; break;
      case DT_STRSZ:
        if (seen_strsz) goto cleanup;
        seen_strsz = true; strsz = (size_t)dyn[i].d_un.d_val; break;
      case DT_SYMENT:
        if (seen_syment) goto cleanup;
        seen_syment = true; syment = (size_t)dyn[i].d_un.d_val; break;
      case DT_REL:
        if (seen_rel) goto cleanup;
        seen_rel = true; rel_vaddr = (ElfW(Addr))dyn[i].d_un.d_ptr; break;
      case DT_RELSZ:
        if (seen_relsz) goto cleanup;
        seen_relsz = true; rel_sz = (size_t)dyn[i].d_un.d_val; break;
      case DT_RELENT:
        if (seen_relent) goto cleanup;
        seen_relent = true; relent = (size_t)dyn[i].d_un.d_val; break;
      case DT_RELA:
        if (seen_rela) goto cleanup;
        seen_rela = true; rela_vaddr = (ElfW(Addr))dyn[i].d_un.d_ptr; break;
      case DT_RELASZ:
        if (seen_relasz) goto cleanup;
        seen_relasz = true; rela_sz = (size_t)dyn[i].d_un.d_val; break;
      case DT_RELAENT:
        if (seen_relaent) goto cleanup;
        seen_relaent = true; relaent = (size_t)dyn[i].d_un.d_val; break;
      case DT_JMPREL:
        if (seen_jmprel) goto cleanup;
        seen_jmprel = true; jmprel_vaddr = (ElfW(Addr))dyn[i].d_un.d_ptr; break;
      case DT_PLTRELSZ:
        if (seen_pltrelsz) goto cleanup;
        seen_pltrelsz = true; jmprel_sz = (size_t)dyn[i].d_un.d_val; break;
      case DT_PLTREL:
        if (seen_pltrel ||
            (dyn[i].d_un.d_val != DT_REL && dyn[i].d_un.d_val != DT_RELA))
          goto cleanup;
        seen_pltrel = true; out->pltrel_type = (int)dyn[i].d_un.d_val; break;
      case DT_RELR:
      case DT_ANDROID_RELR:
        if (seen_relr_ptr) goto cleanup;
        seen_relr_ptr = true;
        relr_vaddr = (ElfW(Addr))dyn[i].d_un.d_ptr;
        break;
      case DT_RELRSZ:
      case DT_ANDROID_RELRSZ:
        if (seen_relr_size) goto cleanup;
        seen_relr_size = true;
        relr_sz = (size_t)dyn[i].d_un.d_val;
        break;
      case DT_RELRENT:
      case DT_ANDROID_RELRENT:
        if (seen_relr_ent) goto cleanup;
        seen_relr_ent = true;
        relr_ent = (size_t)dyn[i].d_un.d_val;
        break;
      case DT_ANDROID_REL:
        if (seen_android_rel_ptr) goto cleanup;
        seen_android_rel_ptr = true;
        android_rel_vaddr = (ElfW(Addr))dyn[i].d_un.d_ptr;
        break;
      case DT_ANDROID_RELSZ:
        if (seen_android_rel_size) goto cleanup;
        seen_android_rel_size = true;
        android_rel_sz = (size_t)dyn[i].d_un.d_val;
        break;
      case DT_ANDROID_RELA:
        if (seen_android_rela_ptr) goto cleanup;
        seen_android_rela_ptr = true;
        android_rela_vaddr = (ElfW(Addr))dyn[i].d_un.d_ptr;
        break;
      case DT_ANDROID_RELASZ:
        if (seen_android_rela_size) goto cleanup;
        seen_android_rela_size = true;
        android_rela_sz = (size_t)dyn[i].d_un.d_val;
        break;
      case DT_TLSDESC_PLT:
      case DT_TLSDESC_GOT:
        LOGE("DT_TLSDESC_* is unsupported by this loader");
        goto cleanup;
      case DT_FLAGS:
        if (seen_flags) goto cleanup;
        seen_flags = true;
        if (((ElfW(Xword))dyn[i].d_un.d_val & DF_STATIC_TLS) != 0) {
          LOGE("DF_STATIC_TLS is unsupported by this loader");
          goto cleanup;
        }
        if (((ElfW(Xword))dyn[i].d_un.d_val & DF_SYMBOLIC) != 0) {
          LOGE("DF_SYMBOLIC requires a self-first lookup scope, which is unsupported");
          goto cleanup;
        }
        break;
      case DT_SYMBOLIC:
        LOGE("DT_SYMBOLIC requires a self-first lookup scope, which is unsupported");
        goto cleanup;
      case DT_VERSYM:
        if (seen_versym) goto cleanup;
        seen_versym = true;
        versym_vaddr = (ElfW(Addr))dyn[i].d_un.d_ptr;
        break;
      case DT_VERNEED:
        if (seen_verneed) goto cleanup;
        seen_verneed = true;
        verneed_vaddr = (ElfW(Addr))dyn[i].d_un.d_ptr;
        break;
      case DT_VERNEEDNUM:
        if (seen_verneed_count) goto cleanup;
        seen_verneed_count = true;
        verneed_count = (size_t)dyn[i].d_un.d_val;
        break;
      case DT_VERDEF:
        if (seen_verdef) goto cleanup;
        seen_verdef = true;
        verdef_vaddr = (ElfW(Addr))dyn[i].d_un.d_ptr;
        break;
      case DT_VERDEFNUM:
        if (seen_verdef_count) goto cleanup;
        seen_verdef_count = true;
        verdef_count = (size_t)dyn[i].d_un.d_val;
        break;
      case DT_GNU_HASH:
        if (seen_gnu_hash) goto cleanup;
        seen_gnu_hash = true; gnu_hash_vaddr = (ElfW(Addr))dyn[i].d_un.d_ptr; break;
      case DT_HASH:
        if (seen_sysv_hash) goto cleanup;
        seen_sysv_hash = true; sysv_hash_vaddr = (ElfW(Addr))dyn[i].d_un.d_ptr; break;
      case DT_INIT:
        if (seen_init) goto cleanup;
        seen_init = true; out->init_vaddr = (ElfW(Addr))dyn[i].d_un.d_ptr; break;
      case DT_INIT_ARRAY:
        if (seen_init_array) goto cleanup;
        seen_init_array = true; out->init_array_vaddr = (ElfW(Addr))dyn[i].d_un.d_ptr; break;
      case DT_INIT_ARRAYSZ:
        if (seen_init_arraysz) goto cleanup;
        seen_init_arraysz = true; out->init_array_sz = (size_t)dyn[i].d_un.d_val; break;
      case DT_NEEDED: {
        if (needed_str_offsets && needed_i < needed_count)
          needed_str_offsets[needed_i++] = (size_t)dyn[i].d_un.d_val;

        break;
      }
      case DT_NULL: i = dyn_count; break;
    }
  }

  /* INFO: Validate required entries */
  bool has_dyn_null = false;
  for (size_t i = 0; i < dyn_count; ++i) {
    if (dyn[i].d_tag == DT_NULL) { has_dyn_null = true; break; }
  }
  if (!has_dyn_null || !seen_syment || syment != sizeof(ElfW(Sym)) ||
      (seen_rel != seen_relsz) || (seen_rela != seen_relasz) ||
      (seen_rel && !seen_relent) || (seen_rela && !seen_relaent) ||
      (seen_relent && (!seen_rel || relent != sizeof(ElfW(Rel)))) ||
      (seen_relaent && (!seen_rela || relaent != sizeof(ElfW(Rela)))) ||
      (seen_jmprel != seen_pltrelsz) || (seen_jmprel != seen_pltrel) ||
      (seen_init_array != seen_init_arraysz) ||
      (seen_jmprel && (jmprel_vaddr == 0 || jmprel_sz == 0)) ||
      (seen_rel && ((rel_vaddr == 0) != (rel_sz == 0))) ||
      (seen_rela && ((rela_vaddr == 0) != (rela_sz == 0))) ||
      (seen_init_array && ((out->init_array_vaddr == 0) != (out->init_array_sz == 0)))) {
    LOGE("Malformed PT_DYNAMIC or unsupported symbol entry size");
    goto cleanup;
  }

  if (!symtab_vaddr || !strtab_vaddr || !strsz || strsz > (16u * 1024u * 1024u)) {
    LOGE("Missing DT_SYMTAB/DT_STRTAB/DT_STRSZ");

    goto cleanup;
  }

  /* INFO: Convert virtual addresses to file offsets */
  if (!vaddr_range_to_offset(phdr, eh->e_phnum, strtab_vaddr, strsz, &out->strtab_off)) {
    LOGE("Failed vaddr_to_offset for symtab/strtab");

    goto cleanup;
  }

  /* INFO: Convert relocation table virtual addresses to file offsets */
  if (rel_vaddr && rel_sz) {
    if (rel_sz % sizeof(ElfW(Rel)) != 0 ||
        !vaddr_range_to_offset(phdr, eh->e_phnum, rel_vaddr, rel_sz, &out->rel_off)) {
      LOGE("Failed vaddr_to_offset for DT_REL");

      goto cleanup;
    }
    out->rel_sz = rel_sz;
  }

  if (rela_vaddr && rela_sz) {
    if (rela_sz % sizeof(ElfW(Rela)) != 0 ||
        !vaddr_range_to_offset(phdr, eh->e_phnum, rela_vaddr, rela_sz, &out->rela_off)) {
      LOGE("Failed vaddr_to_offset for DT_RELA");

      goto cleanup;
    }
    out->rela_sz = rela_sz;
  }

  if (jmprel_vaddr && jmprel_sz) {
    size_t jmprel_ent = out->pltrel_type == DT_RELA ? sizeof(ElfW(Rela)) :
                        out->pltrel_type == DT_REL ? sizeof(ElfW(Rel)) : 0;
    if (jmprel_ent == 0 || jmprel_sz % jmprel_ent != 0 ||
        !vaddr_range_to_offset(phdr, eh->e_phnum, jmprel_vaddr, jmprel_sz, &out->jmprel_off)) {
      LOGE("Failed vaddr_to_offset for DT_JMPREL");

      goto cleanup;
    }
    out->jmprel_sz = jmprel_sz;
  }

  if (seen_relr_ptr != seen_relr_size ||
      (seen_relr_ptr && (relr_vaddr == 0 || relr_sz == 0 || !seen_relr_ent)) ||
      ((seen_relr_ent && !seen_relr_ptr) || (relr_vaddr == 0) != (relr_sz == 0)) ||
      relr_sz > (16u * 1024u * 1024u) ||
      (relr_sz != 0 && (relr_ent != sizeof(ElfW(Addr)) ||
                        relr_sz % sizeof(ElfW(Addr)) != 0 ||
                        !vaddr_range_to_offset(phdr, eh->e_phnum, relr_vaddr,
                                               relr_sz, &out->relr_off)))) {
    LOGE("Invalid DT_RELR/DT_ANDROID_RELR table");
    goto cleanup;
  }
  out->relr_sz = relr_sz;

#ifdef __LP64__
  if (seen_android_rel_ptr || seen_android_rel_size ||
      seen_android_rela_ptr != seen_android_rela_size ||
      (seen_android_rela_ptr && (android_rela_vaddr == 0 || android_rela_sz == 0)) ||
      ((android_rela_vaddr == 0) != (android_rela_sz == 0)) ||
      android_rela_sz > (16u * 1024u * 1024u) ||
      (android_rela_sz != 0 &&
       !vaddr_range_to_offset(phdr, eh->e_phnum, android_rela_vaddr,
                              android_rela_sz, &out->android_rela_off))) {
    LOGE("Invalid DT_ANDROID_RELA table for ELF64");
    goto cleanup;
  }
  out->android_rela_sz = android_rela_sz;
#else
  if (seen_android_rela_ptr || seen_android_rela_size ||
      seen_android_rel_ptr != seen_android_rel_size ||
      (seen_android_rel_ptr && (android_rel_vaddr == 0 || android_rel_sz == 0)) ||
      ((android_rel_vaddr == 0) != (android_rel_sz == 0)) ||
      android_rel_sz > (16u * 1024u * 1024u) ||
      (android_rel_sz != 0 &&
       !vaddr_range_to_offset(phdr, eh->e_phnum, android_rel_vaddr,
                              android_rel_sz, &out->android_rel_off))) {
    LOGE("Invalid DT_ANDROID_REL table for ELF32");
    goto cleanup;
  }
  out->android_rel_sz = android_rel_sz;
#endif

  /* Distinct dynamic relocation streams must not alias: REL/RELA records
   * mutate targets, so parsing an overlapping PLT/RELR/APS2 stream twice can
   * apply addends more than once. */
  const struct {
    off_t off;
    size_t size;
    const char *name;
  } relocation_ranges[] = {
    {out->rel_off, out->rel_sz, "DT_REL"},
    {out->rela_off, out->rela_sz, "DT_RELA"},
    {out->jmprel_off, out->jmprel_sz, "DT_JMPREL"},
    {out->relr_off, out->relr_sz, "DT_RELR"},
    {out->android_rel_off, out->android_rel_sz, "DT_ANDROID_REL"},
    {out->android_rela_off, out->android_rela_sz, "DT_ANDROID_RELA"}
  };
  const size_t relocation_range_count =
      sizeof(relocation_ranges) / sizeof(relocation_ranges[0]);
  for (size_t i = 0; i < relocation_range_count; ++i) {
    if (relocation_ranges[i].size == 0) continue;
    if (relocation_ranges[i].off < 0) goto cleanup;
    for (size_t j = 0; j < i; ++j) {
      if (relocation_ranges[j].size == 0) continue;
      if (relocation_ranges[j].off < 0 ||
          !vex_elf_ranges_disjoint_u64(
              (uint64_t)relocation_ranges[i].off,
              (uint64_t)relocation_ranges[i].size,
              (uint64_t)relocation_ranges[j].off,
              (uint64_t)relocation_ranges[j].size)) {
        LOGE("%s overlaps %s", relocation_ranges[i].name,
             relocation_ranges[j].name);
        goto cleanup;
      }
    }
  }

  /* INFO: Read string table into memory */
  out->strtab = (char *)malloc(strsz + 1);
  if (!out->strtab) {
    LOGE("Failed to allocate memory for string table");

    goto cleanup;
  }

  if (!read_loop_offset(fd, out->strtab, strsz, out->strtab_off)) {
    LOGE("Failed to read string table");

    free(out->strtab);
    out->strtab = NULL;

    goto cleanup;
  }
  out->strtab[strsz] = '\0';

  out->syment = syment;
  out->strsz = strsz;
  out->needed_count = needed_count;
  out->needed_str_offsets = needed_str_offsets;

  out->nsyms = 0;
  if (gnu_hash_vaddr) {
    uint32_t header[4];
    off_t hash_off = 0;
    if (!vaddr_range_to_offset(phdr, eh->e_phnum, gnu_hash_vaddr,
                               sizeof(header), &hash_off) ||
        !read_loop_offset(fd, header, sizeof(header), hash_off)) {
      LOGE("Invalid DT_GNU_HASH header");
      goto cleanup;
    }

    uint32_t nbuckets = header[0];
    uint32_t symoffset = header[1];
    uint32_t bloom_size = header[2];
    if (nbuckets == 0 || bloom_size == 0 ||
        nbuckets > 1048576u || bloom_size > 1048576u ||
        symoffset > 1048576u) {
      LOGE("DT_GNU_HASH dimensions exceed supported bounds");
      goto cleanup;
    }

    uint64_t bloom_bytes = (uint64_t)bloom_size * sizeof(ElfW(Addr));
    uint64_t bucket_bytes = (uint64_t)nbuckets * sizeof(uint32_t);
    uint64_t prefix_bytes = sizeof(header) + bloom_bytes + bucket_bytes;
    if (prefix_bytes > SIZE_MAX ||
        (uint64_t)gnu_hash_vaddr > UINT64_MAX - prefix_bytes)
      goto cleanup;
    uint64_t buckets_vaddr_u64 = (uint64_t)gnu_hash_vaddr + sizeof(header) + bloom_bytes;
    uint64_t chains_vaddr_u64 = buckets_vaddr_u64 + bucket_bytes;
    if (buckets_vaddr_u64 > UINTPTR_MAX || chains_vaddr_u64 > UINTPTR_MAX) {
      LOGE("DT_GNU_HASH address overflow");
      goto cleanup;
    }

    off_t hash_prefix_off = 0;
    if (!vaddr_range_to_offset(phdr, eh->e_phnum, gnu_hash_vaddr,
                               (size_t)prefix_bytes, &hash_prefix_off)) {
      LOGE("DT_GNU_HASH bloom/bucket prefix is out of bounds");
      goto cleanup;
    }
    off_t buckets_off = hash_prefix_off + (off_t)sizeof(header) + (off_t)bloom_bytes;

    uint32_t max_bucket = 0;
    for (uint32_t b = 0; b < nbuckets; ++b) {
      uint32_t bucket = 0;
      if (!read_loop_offset(fd, &bucket, sizeof(bucket),
                            buckets_off + (off_t)(b * sizeof(uint32_t)))) {
        LOGE("Failed to read DT_GNU_HASH bucket %u", b);
        goto cleanup;
      }
      /*
       * A non-empty GNU hash bucket must begin at or after symoffset.
       * Otherwise the bucket points into the unhashed dynsym prefix.
       */
      if (!vex_elf_gnu_hash_bucket_valid(bucket, symoffset)) {
        LOGE("DT_GNU_HASH bucket %u points before symoffset", b);
        goto cleanup;
      }
      if (bucket > 1048576u) {
        LOGE("DT_GNU_HASH bucket %u exceeds supported symbol limit", b);
        goto cleanup;
      }
      if (bucket > max_bucket) max_bucket = bucket;
    }

    if (max_bucket < symoffset) {
      out->nsyms = symoffset;
    } else {
      uint32_t chain_index = max_bucket - symoffset;
      bool chain_terminated = false;
      for (uint32_t walked = 0; walked < 1048576u; ++walked, ++chain_index) {
        uint64_t chain_delta = (uint64_t)chain_index * sizeof(uint32_t);
        if (chains_vaddr_u64 > UINT64_MAX - chain_delta) break;
        uint64_t chain_addr = chains_vaddr_u64 + chain_delta;
        if (chain_addr > UINTPTR_MAX) break;
        off_t chain_off = 0;
        uint32_t chain = 0;
        if (!vaddr_range_to_offset(phdr, eh->e_phnum, (ElfW(Addr))chain_addr,
                                   sizeof(chain), &chain_off) ||
            !read_loop_offset(fd, &chain, sizeof(chain), chain_off)) {
          LOGE("DT_GNU_HASH chain is unterminated or out of bounds");
          goto cleanup;
        }
        if (chain & 1u) {
          out->nsyms = max_bucket + 1u;
          chain_terminated = true;
          break;
        }
        if (max_bucket == UINT32_MAX - 1u) break;
        ++max_bucket;
      }
      if (!chain_terminated) {
        LOGE("DT_GNU_HASH chain exceeds symbol limit");
        goto cleanup;
      }
    }
  } else if (sysv_hash_vaddr) {
    uint32_t header[2];
    off_t hash_off = 0;
    if (!vaddr_range_to_offset(phdr, eh->e_phnum, sysv_hash_vaddr,
                               sizeof(header), &hash_off) ||
        !read_loop_offset(fd, header, sizeof(header), hash_off) ||
        header[0] == 0 || header[0] > 1048576u ||
        header[1] == 0 || header[1] > 1048576u) {
      LOGE("Invalid DT_HASH header");
      goto cleanup;
    }
    uint64_t table_bytes = sizeof(header) +
        (uint64_t)(header[0] + (uint64_t)header[1]) * sizeof(uint32_t);
    off_t ignored_hash_table = 0;
    if (table_bytes > SIZE_MAX ||
        !vaddr_range_to_offset(phdr, eh->e_phnum, sysv_hash_vaddr,
                               (size_t)table_bytes, &ignored_hash_table)) {
      LOGE("DT_HASH table exceeds file-backed PT_LOAD");
      goto cleanup;
    }
    out->nsyms = header[1];
  } else {
    LOGE("Missing DT_GNU_HASH/DT_HASH; cannot bound DT_SYMTAB");
    goto cleanup;
  }

  if (out->nsyms == 0 || out->nsyms > 1048576u ||
      out->nsyms > SIZE_MAX / sizeof(ElfW(Sym)) ||
      !vaddr_range_to_offset(phdr, eh->e_phnum, symtab_vaddr,
                             out->nsyms * sizeof(ElfW(Sym)), &out->symtab_off)) {
    LOGE("DT_SYMTAB exceeds its file-backed PT_LOAD range");
    goto cleanup;
  }

  /* Version tables have no byte-size tags; bound them by their PT_LOAD tail. */
  if (seen_verneed != seen_verneed_count || seen_verdef != seen_verdef_count ||
      ((seen_verneed || seen_verdef) && !seen_versym) ||
      (seen_versym && versym_vaddr == 0) ||
      (seen_verneed && (verneed_vaddr == 0 || verneed_count == 0 ||
                        verneed_count > VEX_ELF_VERSION_MAX_COUNT)) ||
      (seen_verdef && (verdef_vaddr == 0 || verdef_count == 0 ||
                       verdef_count > VEX_ELF_VERSION_MAX_COUNT))) {
    LOGE("Inconsistent DT_VERSYM/DT_VERNEED/DT_VERDEF metadata");
    goto cleanup;
  }

  if (seen_versym) {
    if (out->nsyms > SIZE_MAX / sizeof(uint16_t)) goto cleanup;
    out->versym_sz = out->nsyms * sizeof(uint16_t);
    if (!vaddr_range_to_offset(phdr, eh->e_phnum, versym_vaddr,
                               out->versym_sz, &out->versym_off)) {
      LOGE("DT_VERSYM exceeds file-backed PT_LOAD");
      goto cleanup;
    }
    uint16_t *versym = (uint16_t *)malloc(out->versym_sz);
    if (!versym || !read_loop_offset(fd, versym, out->versym_sz, out->versym_off) ||
        !vex_elf_validate_versym(versym, out->versym_sz, out->nsyms)) {
      LOGE("Malformed DT_VERSYM table");
      free(versym);
      goto cleanup;
    }
    free(versym);
  }

  if (seen_verneed) {
    size_t available = 0;
    if (!vaddr_available_to_offset(phdr, eh->e_phnum, verneed_vaddr,
                                   &out->verneed_off, &available)) {
      LOGE("DT_VERNEED is outside file-backed PT_LOAD");
      goto cleanup;
    }
    if (available > VEX_ELF_VERSION_MAX_BYTES)
      available = VEX_ELF_VERSION_MAX_BYTES;
    out->verneed_sz = available;
    uint8_t *table = (uint8_t *)malloc(available);
    if (!table || !read_loop_offset(fd, table, available, out->verneed_off) ||
        !vex_elf_verneed_files_match_needed(table, available, verneed_count,
                                            out->strtab, out->strsz,
                                            needed_str_offsets, needed_count)) {
      LOGE("Malformed DT_VERNEED table or vn_file is not a DT_NEEDED entry");
      free(table);
      goto cleanup;
    }
    out->verneed_indices = (uint8_t *)calloc(0x8000u, 1);
    if (!out->verneed_indices ||
        !vex_elf_collect_verneed_indices(table, available, verneed_count,
            out->strtab, out->strsz, out->verneed_indices, 0x8000u)) {
      LOGE("DT_VERNEED contains duplicate or unsupported version indices");
      free(table);
      goto cleanup;
    }
    free(table);
    out->verneed_count = verneed_count;
  }

  if (seen_verdef) {
    size_t available = 0;
    if (!vaddr_available_to_offset(phdr, eh->e_phnum, verdef_vaddr,
                                   &out->verdef_off, &available)) {
      LOGE("DT_VERDEF is outside file-backed PT_LOAD");
      goto cleanup;
    }
    if (available > VEX_ELF_VERSION_MAX_BYTES)
      available = VEX_ELF_VERSION_MAX_BYTES;
    out->verdef_sz = available;
    uint8_t *table = (uint8_t *)malloc(available);
    if (!table || !read_loop_offset(fd, table, available, out->verdef_off) ||
        !vex_elf_validate_verdef(table, available, verdef_count,
                                 out->strtab, out->strsz)) {
      LOGE("Malformed DT_VERDEF table");
      free(table);
      goto cleanup;
    }
    out->verdef_indices = (uint8_t *)calloc(0x8000u, 1);
    if (!out->verdef_indices ||
        !vex_elf_collect_verdef_indices(table, available, verdef_count,
            out->strtab, out->strsz, out->verdef_indices, 0x8000u)) {
      LOGE("DT_VERDEF contains duplicate or unsupported version indices");
      free(table);
      goto cleanup;
    }
    free(table);
    out->verdef_count = verdef_count;
  }

  success = true;

cleanup:
  free(dyn);
  if (!success) {
    free(needed_str_offsets);
    free(out->strtab);
    free(out->verneed_indices);
    free(out->verdef_indices);
    out->strtab = NULL;
    out->verneed_indices = NULL;
    out->verdef_indices = NULL;
    out->needed_str_offsets = NULL;
  }

  return success;
}

/* Cross-check every versioned dynsym entry against the correct local
 * VERNEED (undefined) or VERDEF (defined) index namespace. This is metadata
 * validation only; provider-side version selection remains fail-closed. */
static bool validate_dynsym_version_indices(int fd,
                                            const struct elf_dyn_info *info) {
  if (info->versym_sz == 0) return true;
  if (info->nsyms == 0 || info->nsyms > SIZE_MAX / info->syment ||
      info->versym_sz != info->nsyms * sizeof(uint16_t))
    return false;

  /* Bounded chunking avoids allocating a second full dynsym table. */
  const size_t chunk_capacity = 2048u;
  uint8_t *sym_chunk = (uint8_t *)malloc(chunk_capacity * info->syment);
  uint16_t *versym_chunk =
      (uint16_t *)malloc(chunk_capacity * sizeof(uint16_t));
  if (!sym_chunk || !versym_chunk) {
    free(sym_chunk);
    free(versym_chunk);
    return false;
  }

  bool ok = true;
  for (size_t base = 0; base < info->nsyms && ok; base += chunk_capacity) {
    size_t count = info->nsyms - base;
    if (count > chunk_capacity) count = chunk_capacity;
    size_t sym_bytes = count * info->syment;
    size_t versym_bytes = count * sizeof(uint16_t);
    off_t sym_off = info->symtab_off + (off_t)(base * info->syment);
    off_t versym_off = info->versym_off + (off_t)(base * sizeof(uint16_t));

    if (!read_loop_offset(fd, sym_chunk, sym_bytes, sym_off) ||
        !read_loop_offset(fd, versym_chunk, versym_bytes, versym_off)) {
      ok = false;
      break;
    }

    for (size_t j = 0; j < count; ++j) {
      size_t symbol_index = base + j;
      ElfW(Sym) sym;
      uint16_t version_index = 0;
      bool hidden = false;
      memcpy(&sym, sym_chunk + j * info->syment, sizeof(sym));
      if (!vex_elf_versym_index(versym_chunk, versym_bytes, count, j,
                                &version_index, &hidden)) {
        ok = false;
        break;
      }
      (void)hidden;

      /* dynsym[0] is the mandatory all-zero null symbol. */
      if (symbol_index == 0) continue;

      if (sym.st_shndx == SHN_UNDEF) {
        if (version_index == 0 ||
            (version_index > 1 &&
             (!info->verneed_indices || !info->verneed_indices[version_index]))) {
          LOGE("Undefined dynsym[%zu] references missing VERNEED index %u",
               symbol_index, (unsigned)version_index);
          ok = false;
          break;
        }
      } else if (version_index > 1 &&
                 (!info->verdef_indices || !info->verdef_indices[version_index])) {
        LOGE("Defined dynsym[%zu] references missing VERDEF index %u",
             symbol_index, (unsigned)version_index);
        ok = false;
        break;
      }
    }
  }

  free(sym_chunk);
  free(versym_chunk);
  return ok;
}

/* INFO: Look up a symbol by name in the dynamic symbol table. */
static bool find_dynsym_value(int fd, const struct elf_dyn_info *info,
                               const char *sym_name, ElfW(Addr) *out_value) {
  if (!sym_name || !*sym_name || !out_value) return false;

  for (size_t i = 0; i < info->nsyms; ++i) {
    ElfW(Sym) sym;
    off_t sym_off = info->symtab_off + (off_t)(i * info->syment);
    if (!read_loop_offset(fd, &sym, sizeof(sym), sym_off)) return false;

    unsigned char binding = (unsigned char)(sym.st_info >> 4);
    unsigned char type = (unsigned char)(sym.st_info & 0x0fu);
    unsigned char visibility = (unsigned char)(sym.st_other & 0x03u);
    if (sym.st_name == 0 || sym.st_name >= info->strsz ||
        !vex_elf_symbol_binding_exported(binding) ||
        !vex_elf_symbol_visibility_exported(visibility) ||
        !vex_elf_symbol_type_lookup_supported(type) ||
        sym.st_shndx == SHN_UNDEF || sym.st_shndx >= SHN_LORESERVE)
      continue;

    const char *name = &info->strtab[sym.st_name];
    if (!memchr(name, '\0', info->strsz - sym.st_name) ||
        strcmp(name, sym_name) != 0)
      continue;

    /* This is an unversioned lookup (module entry); accept only index 1
     * or a public default version. Explicit hidden historical versions
     * must not win a plain-name lookup. */
    if (info->versym_sz != 0) {
      uint16_t raw = 0, version_index = 0;
      bool hidden = false;
      off_t version_off = info->versym_off + (off_t)(i * sizeof(raw));
      if (!read_loop_offset(fd, &raw, sizeof(raw), version_off) ||
          !vex_elf_versym_index(&raw, sizeof(raw), 1, 0,
                                &version_index, &hidden))
        return false;
      if (version_index == 0 || hidden) continue;
    }

    *out_value = sym.st_value;
    return true;
  }

  LOGE("Exported default symbol not found in dynsym: %s", sym_name);
  return false;
}

#ifdef __LP64__
  #define ELF_R_TYPE ELF64_R_TYPE
  #define ELF_R_SYM ELF64_R_SYM
#else
  #define ELF_R_TYPE ELF32_R_TYPE
  #define ELF_R_SYM ELF32_R_SYM
#endif

/* INFO: Resolve a symbol address - either local or from DT_NEEDED libraries. */
static bool resolve_symbol_addr(int fd, const struct elf_dyn_info *info,
                                struct maps_info *local_map, struct maps_info *remote_map,
                                const char *const *needed_paths, uintptr_t load_bias,
                                size_t sym_idx, uintptr_t *out_addr) {
  ElfW(Sym) sym;
  if (sym_idx >= info->nsyms ||
      sym_idx > (SIZE_MAX - (size_t)info->symtab_off) / info->syment)
    return false;

  if (!read_loop_offset(fd, &sym, sizeof(sym),
                        info->symtab_off + (off_t)(sym_idx * info->syment)))
    return false;

  unsigned char symbol_type = (unsigned char)(sym.st_info & 0x0fu);
  if (!vex_elf_symbol_type_supported(symbol_type)) {
    LOGE("Unsupported TLS/IFUNC dynsym type %u at index %zu",
         (unsigned)symbol_type, sym_idx);
    return false;
  }

  /* Defined symbols: SHN_ABS is not load-biased; unsupported reserved
   * section indices (e.g. COMMON/XINDEX) must not become fake addresses. */
  if (sym.st_shndx != SHN_UNDEF) {
    if (!vex_elf_symbol_runtime_address((uint16_t)sym.st_shndx,
                                       (uint64_t)sym.st_value,
                                       load_bias, out_addr)) {
      LOGE("Unsupported/overflowing dynsym section index %u", (unsigned)sym.st_shndx);
      return false;
    }
    return true;
  }

  /* Undefined imports support GLOBAL/WEAK only; GNU_UNIQUE needs process-wide
   * canonicalization that this mapper does not implement. */
  unsigned char symbol_binding = (unsigned char)(sym.st_info >> 4);
  if (!vex_elf_undefined_symbol_binding_supported(symbol_binding)) {
    LOGE("Unsupported undefined dynsym binding %u at index %zu",
         (unsigned)symbol_binding, sym_idx);
    return false;
  }

  /* INFO: Undefined symbol - resolve from external libraries. */
  if (sym.st_name == 0 || sym.st_name >= info->strsz) return false;
  const char *name = &info->strtab[sym.st_name];
  if (!name || !*name ||
      !memchr(name, '\0', info->strsz - sym.st_name))
    return false;

  /* Never bind a versioned import by name alone. find_func_addr/getSymbAddress
   * does not expose GNU version matching, so an unversioned fallback could bind
   * the wrong ABI. Fail closed until the target module's VERDEF is matched. */
  if (info->versym_sz != 0) {
    uint16_t raw_version = 0;
    uint16_t version_index = 0;
    bool version_hidden = false;
    off_t versym_entry_off = info->versym_off +
        (off_t)(sym_idx * sizeof(raw_version));
    if (!read_loop_offset(fd, &raw_version, sizeof(raw_version), versym_entry_off) ||
        !vex_elf_versym_index(&raw_version, sizeof(raw_version), 1, 0,
                              &version_index, &version_hidden)) {
      LOGE("Failed to read DT_VERSYM for undefined symbol %s", name);
      return false;
    }
    if (version_index == 0) {
      LOGE("Refusing undefined symbol %s with local VERSYM index", name);
      return false;
    }
    (void)version_hidden;
    if (version_index > 1) {
      LOGE("Refusing unversioned fallback for versioned import %s (index %u)",
           name, version_index);
      return false;
    }
  }

  /* TODO: In CSOLoader, they're optional. Since it's broken to solve those *ATM*, just bypass. */
  if (strcmp(name, "__register_frame") == 0 || strcmp(name, "__deregister_frame") == 0) {
    LOGW("Bypassing resolution of EH frame function: %s", name);

    *out_addr = 0;

    return true;
  }

  /* INFO: Search in DT_NEEDED libraries */
  for (size_t i = 0; i < info->needed_count; i++) {
    const char *mod_path = needed_paths ? needed_paths[i] : NULL;
    if (!mod_path) continue;

    void *addr = find_func_addr(local_map, remote_map, mod_path, name);
    if (addr) {
      *out_addr = (uintptr_t)addr;

      return true;
    }
  }

  if (strcmp(name, "dlopen") == 0 || strcmp(name, "dlsym") == 0 || strcmp(name, "dlerror") == 0 || strcmp(name, "dl_iterate_phdr") == 0 || strcmp(name, "dlclose") == 0) {
    const char *linker_dl_symbol = "__dl_dlopen";
    if (strcmp(name, "dlsym") == 0) linker_dl_symbol = "__dl_dlsym";
    else if (strcmp(name, "dlerror") == 0) linker_dl_symbol = "__dl_dlerror";
    else if (strcmp(name, "dl_iterate_phdr") == 0) linker_dl_symbol = "__dl_dl_iterate_phdr";
    else if (strcmp(name, "dlclose") == 0) linker_dl_symbol = "__dl_dlclose";

    LOGD("Trying to resolve %s from main executable as: %s", name, linker_dl_symbol);

    /* INFO: Special-case dlsym since some old devices don't have libdl.so loaded to resolve it from. */
    void *addr = find_func_addr(local_map, remote_map, "/system/bin/" LP_SELECT("linker", "linker64"), linker_dl_symbol);
    if (addr) {
      *out_addr = (uintptr_t)addr;

      return true;
    }
  }

  if (symbol_binding == STB_WEAK) {
    LOGD("Unresolved weak symbol %s resolves to zero", name);
    *out_addr = 0;
    return true;
  }

  LOGE("Failed to resolve external symbol %s", name);
  return false;
}

static bool write_remote_addr(int pid, uintptr_t addr, ElfW(Addr) value);
static bool read_remote_addr(int pid, uintptr_t addr, ElfW(Addr) *out);

struct aps2_apply_context {
  int pid;
  int fd;
  const struct elf_dyn_info *info;
  struct maps_info *local_map;
  struct maps_info *remote_map;
  const char *const *needed_paths;
  uintptr_t load_bias;
  const ElfW(Phdr) *phdr;
  size_t phnum;
};

#ifdef __LP64__
static bool apply_aps2_rela_record(const struct vex_aps2_reloc *r, void *opaque) {
  struct aps2_apply_context *ctx = (struct aps2_apply_context *)opaque;
  unsigned type = (unsigned)ELF_R_TYPE((ElfW(Xword))r->info);
  unsigned sym = (unsigned)ELF_R_SYM((ElfW(Xword))r->info);
  if (vex_elf_relocation_is_noop(type)) return true;
  if (r->offset > UINTPTR_MAX - ctx->load_bias ||
      !vex_elf_load_contains(ctx->phdr, ctx->phnum, r->offset,
                             sizeof(ElfW(Addr)), PF_W))
    return false;

  uintptr_t target = ctx->load_bias + (uintptr_t)r->offset;
  ElfW(Addr) value = 0;

#if defined(__aarch64__)
  if (type == R_AARCH64_RELATIVE) {
    value = (ElfW(Addr))ctx->load_bias + (ElfW(Addr))r->addend;
  } else if (type == R_AARCH64_GLOB_DAT || type == R_AARCH64_JUMP_SLOT ||
             type == R_AARCH64_ABS64) {
    uintptr_t sym_addr = 0;
    if (!resolve_symbol_addr(ctx->fd, ctx->info, ctx->local_map, ctx->remote_map,
                             ctx->needed_paths, ctx->load_bias, sym, &sym_addr))
      return false;
    value = sym_addr ? (ElfW(Addr))sym_addr + (ElfW(Addr))r->addend : 0;
  } else {
    LOGE("Unsupported APS2 AArch64 RELA type %u", type);
    return false;
  }
#elif defined(__x86_64__)
  if (type == R_X86_64_RELATIVE) {
    value = (ElfW(Addr))ctx->load_bias + (ElfW(Addr))r->addend;
  } else if (type == R_X86_64_GLOB_DAT || type == R_X86_64_JUMP_SLOT ||
             type == R_X86_64_64) {
    uintptr_t sym_addr = 0;
    if (!resolve_symbol_addr(ctx->fd, ctx->info, ctx->local_map, ctx->remote_map,
                             ctx->needed_paths, ctx->load_bias, sym, &sym_addr))
      return false;
    value = sym_addr ? (ElfW(Addr))sym_addr + (ElfW(Addr))r->addend : 0;
  } else {
    LOGE("Unsupported APS2 x86_64 RELA type %u", type);
    return false;
  }
#else
  (void)type; (void)sym;
  LOGE("APS2 RELA is unsupported on this architecture");
  return false;
#endif
  return write_remote_addr(ctx->pid, target, value);
}

#else
static bool apply_aps2_rel_record(const struct vex_aps2_reloc *r, void *opaque) {
  struct aps2_apply_context *ctx = (struct aps2_apply_context *)opaque;
  unsigned type = (unsigned)ELF_R_TYPE((ElfW(Word))r->info);
  unsigned sym = (unsigned)ELF_R_SYM((ElfW(Word))r->info);
  if (vex_elf_relocation_is_noop(type)) return true;
  if (r->offset > UINTPTR_MAX - ctx->load_bias ||
      !vex_elf_load_contains(ctx->phdr, ctx->phnum, r->offset,
                             sizeof(ElfW(Addr)), PF_W))
    return false;

  uintptr_t target = ctx->load_bias + (uintptr_t)r->offset;
  ElfW(Addr) addend = 0;
  ElfW(Addr) value = 0;

#if defined(__arm__)
  if (type == R_ARM_RELATIVE) {
    if (!read_remote_addr(ctx->pid, target, &addend)) return false;
    value = (ElfW(Addr))ctx->load_bias + addend;
  } else if (type == R_ARM_GLOB_DAT || type == R_ARM_JUMP_SLOT ||
             type == R_ARM_ABS32) {
    uintptr_t sym_addr = 0;
    if (!resolve_symbol_addr(ctx->fd, ctx->info, ctx->local_map, ctx->remote_map,
                             ctx->needed_paths, ctx->load_bias, sym, &sym_addr))
      return false;
    if (sym_addr == 0) value = 0;
    else if (type == R_ARM_ABS32) {
      if (!read_remote_addr(ctx->pid, target, &addend)) return false;
      value = (ElfW(Addr))sym_addr + addend;
    } else value = (ElfW(Addr))sym_addr;
  } else {
    LOGE("Unsupported APS2 ARM REL type %u", type);
    return false;
  }
#elif defined(__i386__)
  if (type == R_386_RELATIVE) {
    if (!read_remote_addr(ctx->pid, target, &addend)) return false;
    value = (ElfW(Addr))ctx->load_bias + addend;
  } else if (type == R_386_GLOB_DAT || type == R_386_JMP_SLOT ||
             type == R_386_32) {
    uintptr_t sym_addr = 0;
    if (!resolve_symbol_addr(ctx->fd, ctx->info, ctx->local_map, ctx->remote_map,
                             ctx->needed_paths, ctx->load_bias, sym, &sym_addr))
      return false;
    if (sym_addr == 0) value = 0;
    else if (type == R_386_32) {
      if (!read_remote_addr(ctx->pid, target, &addend)) return false;
      value = (ElfW(Addr))sym_addr + addend;
    } else value = (ElfW(Addr))sym_addr;
  } else {
    LOGE("Unsupported APS2 i386 REL type %u", type);
    return false;
  }
#else
  (void)type; (void)sym; (void)addend;
  LOGE("APS2 REL is unsupported on this architecture");
  return false;
#endif
  return write_remote_addr(ctx->pid, target, value);
}
#endif

static bool apply_aps2_section(int pid, int fd, const struct elf_dyn_info *info,
                               struct maps_info *local_map, struct maps_info *remote_map,
                               const char *const *needed_paths, uintptr_t load_bias,
                               const ElfW(Phdr) *phdr, size_t phnum) {
  size_t packed_size = 0;
  off_t packed_off = 0;
#ifdef __LP64__
  packed_size = info->android_rela_sz;
  packed_off = info->android_rela_off;
#else
  packed_size = info->android_rel_sz;
  packed_off = info->android_rel_off;
#endif
  if (packed_size == 0) return true;

  uint8_t *packed = (uint8_t *)malloc(packed_size);
  if (!packed) return false;
  if (!read_loop_offset(fd, packed, packed_size, packed_off)) {
    free(packed);
    return false;
  }

  struct aps2_apply_context context = {
    .pid = pid, .fd = fd, .info = info,
    .local_map = local_map, .remote_map = remote_map,
    .needed_paths = needed_paths, .load_bias = load_bias,
    .phdr = phdr, .phnum = phnum
  };
  bool ok;
#ifdef __LP64__
  ok = vex_aps2_decode(packed, packed_size, true, apply_aps2_rela_record, &context);
#else
  ok = vex_aps2_decode(packed, packed_size, false, apply_aps2_rel_record, &context);
#endif
  free(packed);
  if (!ok) LOGE("Invalid or unsupported APS2 relocation stream");
  return ok;
}

static bool write_remote_addr(int pid, uintptr_t addr, ElfW(Addr) value) {
  return write_proc(pid, addr, &value, sizeof(value)) == (ssize_t)sizeof(value);
}

static bool read_remote_addr(int pid, uintptr_t addr, ElfW(Addr) *out) {
  return read_proc(pid, addr, out, sizeof(*out)) == (ssize_t)sizeof(*out);
}

/* INFO: Process RELA-format relocations from a given offset/size. */
static bool apply_rela_section(int pid, int fd, const struct elf_dyn_info *info,
                               struct maps_info *local_map, struct maps_info *remote_map,
                               const char *const *needed_paths, uintptr_t load_bias,
                               const ElfW(Phdr) *phdr, size_t phnum,
                               off_t rela_off, size_t rela_sz) {
  if (rela_sz % sizeof(ElfW(Rela)) != 0) return false;
  size_t count = rela_sz / sizeof(ElfW(Rela));

  for (size_t i = 0; i < count; i++) {
    ElfW(Rela) r;
    if (!read_loop_offset(fd, &r, sizeof(r), rela_off + (off_t)(i * sizeof(r)))) return false;

    unsigned type = (unsigned)ELF_R_TYPE(r.r_info);
    unsigned sym = (unsigned)ELF_R_SYM(r.r_info);
    if (vex_elf_relocation_is_noop(type)) continue;
    uintptr_t target;
    if (!vex_elf_load_contains(phdr, phnum, (uint64_t)r.r_offset,
                              sizeof(ElfW(Addr)), PF_W) ||
        (uintptr_t)r.r_offset > UINTPTR_MAX - load_bias) {
      LOGE("RELA target 0x%" PRIxPTR " is outside writable PT_LOAD memory",
           (uintptr_t)r.r_offset);
      return false;
    }
    target = load_bias + (uintptr_t)r.r_offset;
    ElfW(Addr) value = 0;

    #if defined(__aarch64__)
      if (type == R_AARCH64_RELATIVE) {
        value = (ElfW(Addr))load_bias + (ElfW(Addr))r.r_addend;
      } else if (type == R_AARCH64_GLOB_DAT || type == R_AARCH64_JUMP_SLOT || type == R_AARCH64_ABS64) {
        uintptr_t sym_addr = 0;
        if (!resolve_symbol_addr(fd, info, local_map, remote_map, needed_paths, load_bias, sym, &sym_addr))
          return false;

        value = sym_addr ? (ElfW(Addr))sym_addr + (ElfW(Addr))r.r_addend : 0;
      } else {
        LOGE("Unsupported AArch64 RELA type %u", type);

        return false;
      }
    #elif defined(__x86_64__)
      if (type == R_X86_64_RELATIVE) {
        value = (ElfW(Addr))load_bias + (ElfW(Addr))r.r_addend;
      } else if (type == R_X86_64_GLOB_DAT || type == R_X86_64_JUMP_SLOT || type == R_X86_64_64) {
        uintptr_t sym_addr = 0;
        if (!resolve_symbol_addr(fd, info, local_map, remote_map, needed_paths, load_bias, sym, &sym_addr))
          return false;

        value = sym_addr ? (ElfW(Addr))sym_addr + (ElfW(Addr))r.r_addend : 0;
      } else {
        LOGE("Unsupported x86_64 RELA type %u", type);
        return false;
      }
    #else
      (void) info; (void) local_map; (void) remote_map; (void) sym; (void) type; (void) needed_paths;

      if (type == 0) value = (ElfW(Addr))load_bias + (ElfW(Addr))r.r_addend;
      else {
        LOGE("Unsupported RELA type %u", type);

        return false;
      }
    #endif

    if (!write_remote_addr(pid, target, value)) return false;
  }

  return true;
}

/* INFO: Process REL-format relocations from a given offset/size. */
static bool apply_rel_section(int pid, int fd, const struct elf_dyn_info *info,
                              struct maps_info *local_map, struct maps_info *remote_map,
                              const char *const *needed_paths, uintptr_t load_bias,
                              const ElfW(Phdr) *phdr, size_t phnum,
                              off_t rel_off, size_t rel_sz) {
  if (rel_sz % sizeof(ElfW(Rel)) != 0) return false;
  size_t count = rel_sz / sizeof(ElfW(Rel));

  for (size_t i = 0; i < count; i++) {
    ElfW(Rel) r;
    if (!read_loop_offset(fd, &r, sizeof(r), rel_off + (off_t)(i * sizeof(r)))) return false;

    unsigned type = (unsigned)ELF_R_TYPE(r.r_info);
    unsigned sym = (unsigned)ELF_R_SYM(r.r_info);
    if (vex_elf_relocation_is_noop(type)) continue;
    uintptr_t target;
    if (!vex_elf_load_contains(phdr, phnum, (uint64_t)r.r_offset,
                              sizeof(ElfW(Addr)), PF_W) ||
        (uintptr_t)r.r_offset > UINTPTR_MAX - load_bias) {
      LOGE("REL target 0x%" PRIxPTR " is outside writable PT_LOAD memory",
           (uintptr_t)r.r_offset);
      return false;
    }
    target = load_bias + (uintptr_t)r.r_offset;
    ElfW(Addr) addend = 0;
    ElfW(Addr) value = 0;

    #if defined(__arm__)
      if (type == R_ARM_RELATIVE) {
        if (!read_remote_addr(pid, target, &addend)) return false;

        value = (ElfW(Addr))load_bias + addend;
      } else if (type == R_ARM_GLOB_DAT || type == R_ARM_JUMP_SLOT || type == R_ARM_ABS32) {
        uintptr_t sym_addr = 0;
        if (!resolve_symbol_addr(fd, info, local_map, remote_map, needed_paths, load_bias, sym, &sym_addr))
          return false;

        if (sym_addr == 0) value = 0;
        else if (type == R_ARM_ABS32) {
          if (!read_remote_addr(pid, target, &addend)) return false;

          value = (ElfW(Addr))sym_addr + addend;
        } else {
          value = (ElfW(Addr))sym_addr;
        }
      } else {
        LOGE("Unsupported ARM REL type %u", type);

        return false;
      }
    #elif defined(__i386__)
      if (type == R_386_RELATIVE) {
        if (!read_remote_addr(pid, target, &addend)) return false;

        value = (ElfW(Addr))load_bias + addend;
      } else if (type == R_386_GLOB_DAT || type == R_386_JMP_SLOT || type == R_386_32) {
        uintptr_t sym_addr = 0;
        if (!resolve_symbol_addr(fd, info, local_map, remote_map, needed_paths, load_bias, sym, &sym_addr))
          return false;

        if (sym_addr == 0) value = 0;
        else if (type == R_386_32) {
          if (!read_remote_addr(pid, target, &addend)) return false;

          value = (ElfW(Addr))sym_addr + addend;
        } else {
          value = (ElfW(Addr))sym_addr;
        }
      } else {
        LOGE("Unsupported i386 REL type %u", type);

        return false;
      }
    #else
      (void) info; (void) local_map; (void) remote_map; (void) sym; (void) type; (void) needed_paths; (void) addend; (void) read_remote_addr; (void) target;

      LOGE("Unsupported REL relocation on this arch");

      return false;
    #endif

    if (!write_remote_addr(pid, target, value)) return false;
  }

  return true;
}

struct relr_apply_context {
  int pid;
  uintptr_t load_bias;
  const ElfW(Phdr) *phdr;
  size_t phnum;
};

static bool apply_one_relr(uint64_t offset, void *opaque) {
  struct relr_apply_context *ctx = (struct relr_apply_context *)opaque;
  if (offset > UINTPTR_MAX - ctx->load_bias ||
      !vex_elf_load_contains(ctx->phdr, ctx->phnum, offset,
                             sizeof(ElfW(Addr)), PF_W)) {
    LOGE("RELR target 0x%" PRIx64 " is outside writable PT_LOAD", offset);
    return false;
  }

  uintptr_t target = ctx->load_bias + (uintptr_t)offset;
  ElfW(Addr) addend = 0;
  if (!read_remote_addr(ctx->pid, target, &addend)) return false;
  return write_remote_addr(ctx->pid, target,
                           (ElfW(Addr))(ctx->load_bias + (uintptr_t)addend));
}

static bool apply_relr_section(int pid, int fd, const struct elf_dyn_info *info,
                               uintptr_t load_bias, const ElfW(Phdr) *phdr, size_t phnum) {
  if (info->relr_sz == 0) return true;
  const size_t word_size = sizeof(ElfW(Addr));
  const size_t count = info->relr_sz / word_size;
  struct vex_relr_decoder decoder = {0};
  struct relr_apply_context context = {
    .pid = pid, .load_bias = load_bias, .phdr = phdr, .phnum = phnum
  };

  for (size_t i = 0; i < count; ++i) {
    ElfW(Addr) entry = 0;
    off_t off = info->relr_off + (off_t)(i * word_size);
    if (!read_loop_offset(fd, &entry, sizeof(entry), off) ||
        !vex_relr_decode_entry(&decoder, (uint64_t)entry, word_size,
                               apply_one_relr, &context)) {
      LOGE("Failed to decode/apply RELR entry %zu", i);
      return false;
    }
  }
  return true;
}

static bool apply_relocations(int pid, int fd, const struct elf_dyn_info *info,
                              struct maps_info *local_map, struct maps_info *remote_map,
                              const char *const *needed_paths, uintptr_t load_bias,
                              const ElfW(Phdr) *phdr, size_t phnum) {
  if (!apply_relr_section(pid, fd, info, load_bias, phdr, phnum)) return false;
  if (!apply_aps2_section(pid, fd, info, local_map, remote_map, needed_paths,
                          load_bias, phdr, phnum))
    return false;

  /* INFO: Process RELA section */
  if (info->rela_sz && info->rela_off) {
    if (!apply_rela_section(pid, fd, info, local_map, remote_map, needed_paths, load_bias, phdr, phnum, info->rela_off, info->rela_sz))
      return false;
  }

  /* INFO: Process REL section */
  if (info->rel_sz && info->rel_off) {
    if (!apply_rel_section(pid, fd, info, local_map, remote_map, needed_paths, load_bias, phdr, phnum, info->rel_off, info->rel_sz))
      return false;
  }

  /* INFO: Process JMPREL section (PLT relocations) - uses same format as RELA/REL */
  if (info->jmprel_sz && info->jmprel_off) {
    if (info->pltrel_type == DT_RELA) {
      if (!apply_rela_section(pid, fd, info, local_map, remote_map, needed_paths, load_bias, phdr, phnum, info->jmprel_off, info->jmprel_sz))
        return false;
    } else if (info->pltrel_type == DT_REL) {
      if (!apply_rel_section(pid, fd, info, local_map, remote_map, needed_paths, load_bias, phdr, phnum, info->jmprel_off, info->jmprel_sz))
        return false;
    } else {
      LOGE("Unknown DT_PLTREL type %d", info->pltrel_type);

      return false;
    }
  }

  return true;
}

/* Run constructors only after relocations and final page protections are in place. */
static bool run_init_functions(int pid, struct user_regs_struct *regs,
                                struct maps_info *remote_map,
                                const struct elf_dyn_info *info, uintptr_t load_bias,
                                const ElfW(Phdr) *phdr, size_t phnum) {
  struct user_regs_struct saved = *regs;
  void *return_addr = find_module_return_addr(remote_map, "libc.so");

  if (!return_addr) {
    LOGE("Failed to find a return address in libc.so, skipping library initializers");
    return true;
  }

  if (info->init_vaddr &&
      (!vex_elf_load_contains(phdr, phnum, (uint64_t)info->init_vaddr, 1, PF_X) ||
       (uintptr_t)info->init_vaddr > UINTPTR_MAX - load_bias)) {
    LOGE("DT_INIT points outside executable PT_LOAD memory");
    return false;
  }

  size_t count = 0;
  if (info->init_array_sz != 0) {
    if (info->init_array_vaddr == 0 ||
        info->init_array_sz % sizeof(ElfW(Addr)) != 0 ||
        info->init_array_sz / sizeof(ElfW(Addr)) > 4096 ||
        !vex_elf_load_contains(phdr, phnum, (uint64_t)info->init_array_vaddr,
                              (uint64_t)info->init_array_sz, PF_R) ||
        (uintptr_t)info->init_array_vaddr > UINTPTR_MAX - load_bias) {
      LOGE("DT_INIT_ARRAY range is invalid or exceeds the constructor limit");
      return false;
    }
    count = info->init_array_sz / sizeof(ElfW(Addr));
  }

  /* Validate every constructor pointer before executing any module code. */
  ElfW(Addr) *constructors = NULL;
  if (count != 0) {
    constructors = (ElfW(Addr) *)calloc(count, sizeof(*constructors));
    if (!constructors) {
      LOGE("Failed to allocate constructor validation table");
      return false;
    }

    uintptr_t array_base = load_bias + (uintptr_t)info->init_array_vaddr;
    for (size_t i = 0; i < count; ++i) {
      uintptr_t slot = array_base + i * sizeof(ElfW(Addr));
      if (read_proc(pid, slot, &constructors[i], sizeof(constructors[i])) !=
          (ssize_t)sizeof(constructors[i])) {
        LOGE("Failed to read DT_INIT_ARRAY entry %zu at %p", i, (void *)slot);
        free(constructors);
        return false;
      }

      uintptr_t fn = (uintptr_t)constructors[i];
      if (fn == 0) continue;
      if (fn < load_bias ||
          !vex_elf_load_contains(phdr, phnum, (uint64_t)(fn - load_bias), 1, PF_X)) {
        LOGE("DT_INIT_ARRAY[%zu] points outside executable PT_LOAD memory", i);
        free(constructors);
        return false;
      }
    }
  }

  if (info->init_vaddr) {
    uintptr_t fn = load_bias + (uintptr_t)info->init_vaddr;
    LOGD("calling DT_INIT at %p", (void *)fn);
    remote_call(pid, regs, fn, (uintptr_t)return_addr, NULL, 0);
    bool faulted = (uintptr_t)regs->REG_IP != (uintptr_t)return_addr;
    *regs = saved;
    if (faulted) {
      LOGE("DT_INIT faulted, skipping remaining initializers");
      free(constructors);
      return false;
    }
  }

  for (size_t i = 0; i < count; ++i) {
    uintptr_t fn = (uintptr_t)constructors[i];
    if (fn == 0) continue;

    LOGD("calling DT_INIT_ARRAY[%zu] at %p", i, (void *)fn);
    remote_call(pid, regs, fn, (uintptr_t)return_addr, NULL, 0);
    bool faulted = (uintptr_t)regs->REG_IP != (uintptr_t)return_addr;
    *regs = saved;
    if (faulted) {
      LOGE("DT_INIT_ARRAY[%zu] faulted, stopping initializers", i);
      free(constructors);
      return false;
    }
  }

  free(constructors);
  *regs = saved;
  return true;
}

bool remote_csoloader_load_and_resolve_entry(int pid, struct user_regs_struct *regs,
                                             struct maps_info *remote_map, struct maps_info *local_map,
                                             const char *lib_path, uintptr_t *out_base,
                                             size_t *out_total_size, uintptr_t *out_entry) {
  struct user_regs_struct regs_saved = *regs;

  long page_size_long = sysconf(_SC_PAGESIZE);
  if (page_size_long <= 0) {
    LOGE("sysconf(_SC_PAGESIZE) failed");

    return false;
  }

  size_t page_size = (size_t)page_size_long;

  int fd = open(lib_path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    PLOGE("open %s", lib_path);

    return false;
  }

  /* INFO: Parse ELF headers and compute mapping size */
  ElfW(Ehdr) eh;
  ElfW(Phdr) *phdr = NULL;
  ElfW(Addr) min_vaddr = 0;
  size_t map_size = 0;

  if (!compute_load_layout(fd, page_size, &eh, &phdr, &min_vaddr, &map_size)) {
    LOGE("Failed to parse ELF phdrs for %s", lib_path);
    close(fd);

    return false;
  }

  /* INFO: It's better to go raw syscall. It is problematic for new Android versions,
             which seems to be related to IBT (Indirect Branch Tracking) and GCS
             (Guarded Control Stack) enforcement, which interfers when trying
             to use libc's functions.
  */
  uintptr_t syscall_gadget = find_syscall_gadget(pid, remote_map);
  if (!syscall_gadget) {
    LOGE("Failed to find syscall gadget");

    free(phdr);
    close(fd);

    return false;
  }

  size_t path_len = strlen(lib_path) + 1;
  uintptr_t remote_path = regs_saved.REG_SP - ALIGN_UP(path_len, 16);
  if (write_proc(pid, remote_path, lib_path, path_len) != (ssize_t)path_len) {
    LOGE("Failed to write remote path string to stack");

    free(phdr);
    close(fd);

    return false;
  }

  /* INFO: Ensure remote_call's own stack usage stays below our string */
  regs->REG_SP = remote_path;

  long args[6];
  args[0] = AT_FDCWD;
  args[1] = (long)remote_path;
  args[2] = O_RDONLY | O_CLOEXEC;
  args[3] = 0;

  long remote_fd = remote_syscall(pid, regs, syscall_gadget, SYS_openat, args, 4);
  if (remote_fd < 0) {
    LOGE("Failed to open remote file: %s (%ld)", lib_path, remote_fd);

    free(phdr);
    close(fd);

    return false;
  }

  void *remote_path_zerod = calloc(1, ALIGN_UP(path_len, 16));
  if (!remote_path_zerod) {
    LOGE("Failed to allocate memory for zeroed path");

    args[0] = remote_fd;
    remote_syscall(pid, regs, syscall_gadget, SYS_close, args, 1);

    free(phdr);
    close(fd);

    return false;
  }

  if (write_proc(pid, remote_path, remote_path_zerod, ALIGN_UP(path_len, 16)) != (ssize_t)ALIGN_UP(path_len, 16)) {
    LOGE("Failed to zero remote path string on stack");

    free(remote_path_zerod);

    args[0] = remote_fd;
    remote_syscall(pid, regs, syscall_gadget, SYS_close, args, 1);

    free(phdr);
    close(fd);

    return false;
  }

  free(remote_path_zerod);

  /* INFO: Request an LP64 base 4GiB+ so the mapping starts high and stays
             farther from the areas where the target process is more likely to
             create VMAs later. */
  uintptr_t min_addr = sizeof(void *) == 8 ? 0x100000000ULL : (uintptr_t)0;
  args[0] = (long)min_addr;
  args[1] = (long)map_size;
  args[2] = PROT_NONE;
  args[3] = MAP_PRIVATE | MAP_ANONYMOUS;
  args[4] = -1;
  args[5] = 0;

  long remote_base_ret = remote_syscall(pid, regs, syscall_gadget, SYS_mmap, args, 6);
  if (remote_base_ret == 0 || is_remote_syscall_err(remote_base_ret)) {
    LOGE("remote mmap reserve failed: %ld", remote_base_ret);


    args[0] = remote_fd;
    remote_syscall(pid, regs, syscall_gadget, SYS_close, args, 1);

    free(phdr);
    close(fd);

    return false;
  }
  uintptr_t remote_base = (uintptr_t)remote_base_ret;

  /* load_bias and every segment end must remain representable in the tracee. */
  if (remote_base < (uintptr_t)min_vaddr || remote_base > UINTPTR_MAX - map_size) {
    LOGE("remote mapping base cannot represent the ELF load bias/range");
    cleanup_remote_mapping(pid, regs, syscall_gadget, remote_base, map_size, remote_fd);
    free(phdr);
    close(fd);
    return false;
  }

#ifdef __LP64__
  if (remote_base < min_addr) {
    LOGE("remote mmap reserve returned low base %p (< %p)", (void *)remote_base, (void *)min_addr);


    args[0] = (long)remote_base;
    args[1] = (long)map_size;

    remote_syscall(pid, regs, syscall_gadget, SYS_munmap, args, 2);

    args[0] = remote_fd;

    remote_syscall(pid, regs, syscall_gadget, SYS_close, args, 1);

    free(phdr);
    close(fd);

    return false;
  }
 #endif

  uintptr_t load_bias = remote_base - (uintptr_t)min_vaddr;

  /* INFO: Track segments for later protection finalization */
  struct {
    uintptr_t addr;
    size_t len;
    int final_prot;
  } segs[64];

  size_t segs_count = 0;

  /* INFO: Map non-writable PT_LOAD from file */
  for (int i = 0; i < eh.e_phnum; i++) {
    if (phdr[i].p_type != PT_LOAD || phdr[i].p_memsz == 0) continue;

    uintptr_t seg_start = (uintptr_t)phdr[i].p_vaddr + load_bias;
    uintptr_t seg_page = page_start(seg_start, page_size);
    uintptr_t seg_end = (uintptr_t)phdr[i].p_vaddr + (uintptr_t)phdr[i].p_memsz + load_bias;
    uintptr_t seg_page_end = page_end(seg_end, page_size);
    size_t seg_page_len = (size_t)(seg_page_end - seg_page);

    bool is_writable = (phdr[i].p_flags & PF_W) != 0;

    if (is_writable) {
      off_t seg_offset = (off_t)phdr[i].p_offset;
      off_t file_page_offset = (off_t)page_start((uintptr_t)seg_offset, page_size);
      uintptr_t file_end = (uintptr_t)phdr[i].p_vaddr + (uintptr_t)phdr[i].p_filesz + load_bias;
      uintptr_t file_page_end = phdr[i].p_filesz > 0
          ? page_end(file_end, page_size) : seg_page;

      if (phdr[i].p_filesz > 0) {

        size_t file_map_len = (size_t)(file_page_end - seg_page);
        args[0] = (long)seg_page;
        args[1] = (long)file_map_len;
        args[2] = PROT_READ | PROT_WRITE;
        args[3] = MAP_FIXED | MAP_PRIVATE;
        args[4] = remote_fd;
        args[5] = remote_mmap_offset_arg(file_page_offset, page_size);

        long seg_map_ret = remote_syscall(pid, regs, syscall_gadget, SYS_mmap, args, 6);
        if (seg_map_ret == 0 || is_remote_syscall_err(seg_map_ret)) {
          LOGE("remote mmap writable file-backed segment failed for phdr %d", i);


          cleanup_remote_mapping(pid, regs, syscall_gadget, remote_base, map_size, remote_fd);
          free(phdr);
          close(fd);

          return false;
        }

        /* Zero the file-backed page tail before final protections. */
        if (file_page_end > file_end &&
            !zero_remote_range(pid, file_end, (size_t)(file_page_end - file_end))) {
          LOGE("Failed to zero tail for phdr %d", i);
          cleanup_remote_mapping(pid, regs, syscall_gadget, remote_base, map_size, remote_fd);
          free(phdr);
          close(fd);
          return false;
        }
      }

      if (seg_page_end > file_page_end) {

        args[0] = (long)file_page_end;
        args[1] = (long)(seg_page_end - file_page_end);
        args[2] = PROT_READ | PROT_WRITE;
        args[3] = MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS;
        args[4] = -1;
        args[5] = 0;

        long bss_map_ret = remote_syscall(pid, regs, syscall_gadget, SYS_mmap, args, 6);
        if (bss_map_ret == 0 || is_remote_syscall_err(bss_map_ret)) {
          LOGE("remote mmap bss segment failed for phdr %d", i);


          cleanup_remote_mapping(pid, regs, syscall_gadget, remote_base, map_size, remote_fd);
          free(phdr);
          close(fd);

          return false;
        }
      }
    } else {
      off_t seg_offset = (off_t)phdr[i].p_offset;
      off_t file_page_offset = (off_t)page_start((uintptr_t)seg_offset, page_size);
      uintptr_t file_end = (uintptr_t)phdr[i].p_vaddr + (uintptr_t)phdr[i].p_filesz + load_bias;
      uintptr_t file_page_end = phdr[i].p_filesz > 0
          ? page_end(file_end, page_size) : seg_page;

      if (phdr[i].p_filesz > 0) {

        size_t file_map_len = (size_t)(file_page_end - seg_page);
        args[0] = (long)seg_page;
        args[1] = (long)file_map_len;
        args[2] = PROT_READ | PROT_WRITE;
        args[3] = MAP_FIXED | MAP_PRIVATE;
        args[4] = remote_fd;
        args[5] = remote_mmap_offset_arg(file_page_offset, page_size);

        long seg_map_ret = remote_syscall(pid, regs, syscall_gadget, SYS_mmap, args, 6);
        if (seg_map_ret == 0 || is_remote_syscall_err(seg_map_ret)) {
          LOGE("remote mmap file-backed segment failed for phdr %d", i);


          cleanup_remote_mapping(pid, regs, syscall_gadget, remote_base, map_size, remote_fd);
          free(phdr);
          close(fd);

          return false;
        }
        /* Read-only PT_LOADs require identical file-tail zero-fill semantics. */
        if (file_page_end > file_end &&
            !zero_remote_range(pid, file_end, (size_t)(file_page_end - file_end))) {
          LOGE("Failed to zero non-writable PT_LOAD tail for phdr %d", i);
          cleanup_remote_mapping(pid, regs, syscall_gadget, remote_base, map_size, remote_fd);
          free(phdr);
          close(fd);
          return false;
        }
      }

      if (seg_page_end > file_page_end) {

        args[0] = (long)file_page_end;
        args[1] = (long)(seg_page_end - file_page_end);
        args[2] = PROT_READ | PROT_WRITE;
        args[3] = MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS;
        args[4] = -1;
        args[5] = 0;

        long bss_map_ret = remote_syscall(pid, regs, syscall_gadget, SYS_mmap, args, 6);
        if (bss_map_ret == 0 || is_remote_syscall_err(bss_map_ret)) {
          LOGE("remote mmap bss segment failed for phdr %d", i);


          cleanup_remote_mapping(pid, regs, syscall_gadget, remote_base, map_size, remote_fd);
          free(phdr);
          close(fd);

          return false;
        }
      }
    }

    /* INFO: Record segment info for later protection finalization */
    int prot = 0;

    if (phdr[i].p_flags & PF_R) prot |= PROT_READ;
    if (phdr[i].p_flags & PF_W) prot |= PROT_WRITE;
    if (phdr[i].p_flags & PF_X) prot |= PROT_EXEC;

    if (segs_count >= (sizeof(segs) / sizeof(segs[0]))) {
      LOGE("Too many PT_LOAD segments (over %zu)", sizeof(segs) / sizeof(segs[0]));
      cleanup_remote_mapping(pid, regs, syscall_gadget, remote_base, map_size, remote_fd);
      free(phdr);
      close(fd);
      return false;
    }

    segs[segs_count].addr = seg_page;
    segs[segs_count].len = seg_page_len;
    segs[segs_count].final_prot = prot;
    segs_count++;
  }


  args[0] = remote_fd;
  remote_syscall(pid, regs, syscall_gadget, SYS_close, args, 1);
  remote_fd = -1;

  struct elf_dyn_info dinfo;
  if (!elf_load_dyn_info(fd, &eh, phdr, &dinfo)) {
    LOGE("Failed to load ELF dynamic info");

    cleanup_remote_mapping(pid, regs, syscall_gadget, remote_base, map_size, remote_fd);
    free(phdr);
    close(fd);

    return false;
  }

  if (!validate_dynsym_version_indices(fd, &dinfo)) {
    LOGE("DT_VERSYM indices do not match VERNEED/VERDEF records");
    cleanup_remote_mapping(pid, regs, syscall_gadget, remote_base, map_size, remote_fd);
    elf_dyn_info_destroy(&dinfo);
    free(phdr);
    close(fd);
    return false;
  }

  const char **needed_paths = NULL;
  if (dinfo.needed_count) {
    needed_paths = (const char **)calloc(dinfo.needed_count, sizeof(char *));
    if (!needed_paths) {
      LOGE("Failed to allocate memory for needed paths");

      cleanup_remote_mapping(pid, regs, syscall_gadget, remote_base, map_size, remote_fd);
      elf_dyn_info_destroy(&dinfo);
      free(phdr);
      close(fd);

      return false;
    }

    for (size_t i = 0; i < dinfo.needed_count; i++) {
      size_t off = dinfo.needed_str_offsets[i];

      if (off >= dinfo.strsz) continue;

      const char *soname = &dinfo.strtab[off];
      if (!memchr(soname, '\0', dinfo.strsz - off)) {
        LOGE("DT_NEEDED[%zu] is not terminated within DT_STRTAB", i);
        cleanup_remote_mapping(pid, regs, syscall_gadget, remote_base, map_size, remote_fd);
        free((void *)needed_paths);
        elf_dyn_info_destroy(&dinfo);
        free(phdr);
        close(fd);
        return false;
      }
      needed_paths[i] = find_remote_module_path(remote_map, soname);
    }
  }

  /* INFO: Apply all relocations */
  if (!apply_relocations(pid, fd, &dinfo, local_map, remote_map, needed_paths, load_bias,
                          phdr, eh.e_phnum)) {
    LOGE("Failed to apply relocations");

    cleanup_remote_mapping(pid, regs, syscall_gadget, remote_base, map_size, remote_fd);
    free((void *)needed_paths);
    elf_dyn_info_destroy(&dinfo);
    free(phdr);
    close(fd);

    return false;
  }

  /* INFO: Finalize segment protections after relocations */
  for (size_t i = 0; i < segs_count; i++) {

    args[0] = (long)segs[i].addr;
    args[1] = (long)segs[i].len;
    args[2] = segs[i].final_prot;

    long mp_ret = remote_syscall(pid, regs, syscall_gadget, SYS_mprotect, args, 3);
    if (mp_ret < 0) {
      LOGE("Failed to set final protections for segment at %p: %ld", (void *)segs[i].addr, mp_ret);


      cleanup_remote_mapping(pid, regs, syscall_gadget, remote_base, map_size, remote_fd);

      free((void *)needed_paths);
      elf_dyn_info_destroy(&dinfo);
      free(phdr);
      close(fd);

      return false;
    }
  }

  /* GNU RELRO becomes read-only only after every relocation has completed. */
  if (!protect_remote_gnu_relro(pid, regs, syscall_gadget, phdr,
                                (size_t)eh.e_phnum, load_bias, page_size)) {
    LOGE("Failed to apply PT_GNU_RELRO protections");
    cleanup_remote_mapping(pid, regs, syscall_gadget, remote_base, map_size, remote_fd);
    free((void *)needed_paths);
    elf_dyn_info_destroy(&dinfo);
    free(phdr);
    close(fd);
    return false;
  }

  /* ELF constructors must run after relocation/protection and before module entry. */
  if (!run_init_functions(pid, regs, remote_map, &dinfo, load_bias, phdr, eh.e_phnum)) {
    LOGE("ELF constructor validation/execution failed");
    cleanup_remote_mapping(pid, regs, syscall_gadget, remote_base, map_size, remote_fd);
    free((void *)needed_paths);
    elf_dyn_info_destroy(&dinfo);
    free(phdr);
    close(fd);
    return false;
  }

  ElfW(Addr) entry_value = 0;
  if (!find_dynsym_value(fd, &dinfo, "entry", &entry_value)) {
    LOGE("Failed to resolve entry from ELF dynsym");

    cleanup_remote_mapping(pid, regs, syscall_gadget, remote_base, map_size, remote_fd);
    free((void *)needed_paths);
    elf_dyn_info_destroy(&dinfo);
    free(phdr);
    close(fd);

    return false;
  }

  /* The entry symbol must resolve inside an executable PT_LOAD range. */
  if (!vex_elf_load_contains(phdr, (size_t)eh.e_phnum,
                             (uint64_t)entry_value, 1, PF_X) ||
      (uint64_t)entry_value > UINTPTR_MAX - load_bias) {
    LOGE("ELF entry symbol is outside executable PT_LOAD memory");
    cleanup_remote_mapping(pid, regs, syscall_gadget, remote_base, map_size, remote_fd);
    free((void *)needed_paths);
    elf_dyn_info_destroy(&dinfo);
    free(phdr);
    close(fd);
    return false;
  }

  uintptr_t remote_entry = load_bias + (uintptr_t)entry_value;

  free((void *)needed_paths);
  elf_dyn_info_destroy(&dinfo);
  free(phdr);
  close(fd);

  *out_base = remote_base;
  *out_total_size = map_size;
  *out_entry = remote_entry;

  LOGI("remote mapped %s at %p (size %zu), entry %p", lib_path, (void *)remote_base, map_size, (void *)remote_entry);

  return true;
}
