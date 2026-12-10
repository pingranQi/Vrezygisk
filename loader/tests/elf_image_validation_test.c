/* SPDX-License-Identifier: AGPL-3.0-only
 * /data/adb/modules/rezygisk/loader/tests/elf_image_validation_test.c
 *
 * Host-side regression tests for checked ELF layout and GNU_RELRO validation.
 */
#include "elf_image_validation.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void init_image(ElfW(Ehdr) *eh, ElfW(Phdr) *phdr) {
  memset(eh, 0, sizeof(*eh));
  memset(phdr, 0, 3 * sizeof(*phdr));

  memcpy(eh->e_ident, ELFMAG, SELFMAG);
  eh->e_ident[EI_CLASS] = VEX_ELF_NATIVE_CLASS;
  eh->e_ident[EI_DATA] = ELFDATA2LSB;
  eh->e_ident[EI_VERSION] = EV_CURRENT;
  eh->e_type = ET_DYN;
  eh->e_machine = VEX_ELF_NATIVE_MACHINE;
  eh->e_version = EV_CURRENT;
  eh->e_ehsize = sizeof(*eh);
  eh->e_phoff = sizeof(*eh);
  eh->e_phentsize = sizeof(*phdr);
  eh->e_phnum = 2;

  phdr[0].p_type = PT_LOAD;
  phdr[0].p_offset = 0x4000;
  phdr[0].p_vaddr = 0x4000;
  phdr[0].p_filesz = 0x3000;
  phdr[0].p_memsz = 0x4000;
  phdr[0].p_flags = PF_R | PF_W;
  phdr[0].p_align = 0x1000;

  phdr[1].p_type = PT_DYNAMIC;
  phdr[1].p_offset = 0x4100;
  phdr[1].p_vaddr = 0x4100;
  phdr[1].p_filesz = sizeof(ElfW(Dyn));
  phdr[1].p_memsz = sizeof(ElfW(Dyn));
  phdr[1].p_flags = PF_R | PF_W;
  phdr[1].p_align = sizeof(ElfW(Addr));
}

static int validate(ElfW(Ehdr) *eh, ElfW(Phdr) *phdr, size_t page_size) {
  ElfW(Addr) low = 0;
  size_t map_size = 0;
  const uint64_t file_size = 0x10000;
  return vex_elf_validate_layout(eh, phdr, file_size, page_size,
                                 &low, &map_size) ? 1 : 0;
}

static int expect(const char *name, int actual, int expected) {
  if (actual == expected) {
    printf("[PASS] %s\n", name);
    return 0;
  }
  fprintf(stderr, "[FAIL] %s: expected %d, got %d\n",
          name, expected, actual);
  return 1;
}

int main(void) {
  int failures = 0;
  failures += expect("GNU hash: empty bucket", vex_elf_gnu_hash_bucket_valid(0, 7), 1);
  failures += expect("GNU hash: first hashed symbol", vex_elf_gnu_hash_bucket_valid(7, 7), 1);
  failures += expect("GNU hash: later hashed symbol", vex_elf_gnu_hash_bucket_valid(11, 7), 1);
  failures += expect("GNU hash: reject bucket before symoffset", vex_elf_gnu_hash_bucket_valid(6, 7), 0);
  ElfW(Ehdr) eh;
  ElfW(Phdr) phdr[3];

  /* No RELRO is valid. */
  init_image(&eh, phdr);
  failures += expect("4K: no RELRO", validate(&eh, phdr, 0x1000), 1);

  /* RELRO ending on a runtime page boundary is valid. */
  init_image(&eh, phdr);
  eh.e_phnum = 3;
  phdr[2].p_type = PT_GNU_RELRO;
  phdr[2].p_vaddr = 0x5000;
  phdr[2].p_memsz = 0x1000;
  failures += expect("4K: page-aligned RELRO end", validate(&eh, phdr, 0x1000), 1);

  /* Rounding the end upward would freeze ordinary writable data. */
  init_image(&eh, phdr);
  eh.e_phnum = 3;
  phdr[2].p_type = PT_GNU_RELRO;
  phdr[2].p_vaddr = 0x5000;
  phdr[2].p_memsz = 0x800;
  failures += expect("4K: reject RELRO before writable tail", validate(&eh, phdr, 0x1000), 0);

  /* An unaligned RELRO end is safe when it is exactly the PT_LOAD end. */
  init_image(&eh, phdr);
  phdr[0].p_memsz = 0x3800;
  eh.e_phnum = 3;
  phdr[2].p_type = PT_GNU_RELRO;
  phdr[2].p_vaddr = 0x7000;
  phdr[2].p_memsz = 0x800;
  failures += expect("4K: unaligned RELRO at PT_LOAD end", validate(&eh, phdr, 0x1000), 1);

  /* A partial leading page is accepted only at the PT_LOAD's own start. */
  init_image(&eh, phdr);
  phdr[0].p_offset = 0x4800;
  phdr[0].p_vaddr = 0x4800;
  phdr[0].p_filesz = 0x2800;
  phdr[0].p_memsz = 0x3800;
  eh.e_phnum = 3;
  phdr[2].p_type = PT_GNU_RELRO;
  phdr[2].p_vaddr = 0x4800;
  phdr[2].p_memsz = 0x800;
  failures += expect("4K: RELRO starts at PT_LOAD start", validate(&eh, phdr, 0x1000), 1);

  init_image(&eh, phdr);
  eh.e_phnum = 3;
  phdr[2].p_type = PT_GNU_RELRO;
  phdr[2].p_vaddr = 0x4800;
  phdr[2].p_memsz = 0x800;
  failures += expect("4K: reject partial leading page", validate(&eh, phdr, 0x1000), 0);

  /* A 16K-aligned ELF layout must validate under a 16K page size. */
  init_image(&eh, phdr);
  phdr[0].p_align = 0x4000;
  phdr[0].p_memsz = 0x8000;
  phdr[0].p_filesz = 0x6000;
  phdr[0].p_offset = 0x4000;
  phdr[0].p_vaddr = 0x4000;
  phdr[1].p_offset = 0x4100;
  phdr[1].p_vaddr = 0x4100;
  eh.e_phnum = 3;
  phdr[2].p_type = PT_GNU_RELRO;
  phdr[2].p_vaddr = 0x8000;
  phdr[2].p_memsz = 0x4000;
  failures += expect("16K: aligned ELF and RELRO", validate(&eh, phdr, 0x4000), 1);

  if (failures != 0) {
    fprintf(stderr, "%d ELF validation test(s) failed\n", failures);
    return EXIT_FAILURE;
  }
  puts("All ELF validation tests passed.");
  return EXIT_SUCCESS;
}
