/* SPDX-License-Identifier: AGPL-3.0-only
 * /data/adb/modules/rezygisk/tests/host/test_elf_image_validation.c
 */
#include <assert.h>
#include <elf.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "elf_image_validation.h"

static void make_valid(ElfW(Ehdr) *eh, ElfW(Phdr) *ph) {
  memset(eh, 0, sizeof(*eh));
  memset(ph, 0, 2 * sizeof(*ph));

  memcpy(eh->e_ident, ELFMAG, SELFMAG);
  eh->e_ident[EI_CLASS] = VEX_ELF_NATIVE_CLASS;
  eh->e_ident[EI_DATA] = ELFDATA2LSB;
  eh->e_ident[EI_VERSION] = EV_CURRENT;
  eh->e_type = ET_DYN;
  eh->e_machine = VEX_ELF_NATIVE_MACHINE;
  eh->e_version = EV_CURRENT;
  eh->e_ehsize = sizeof(*eh);
  eh->e_phoff = sizeof(*eh);
  eh->e_phentsize = sizeof(*ph);
  eh->e_phnum = 2;

  ph[0].p_type = PT_LOAD;
  ph[0].p_offset = 0;
  ph[0].p_vaddr = 0x1000;
  ph[0].p_filesz = 0x3000;
  ph[0].p_memsz = 0x3000;
  ph[0].p_flags = PF_R | PF_X;
  ph[0].p_align = 0x1000;

  ph[1].p_type = PT_DYNAMIC;
  ph[1].p_offset = 0x200;
  ph[1].p_vaddr = 0x1200;
  ph[1].p_filesz = 2 * sizeof(ElfW(Dyn));
  ph[1].p_memsz = ph[1].p_filesz;
  ph[1].p_flags = PF_R;
  ph[1].p_align = sizeof(ElfW(Addr));
}

static bool valid(ElfW(Ehdr) *eh, ElfW(Phdr) *ph) {
  ElfW(Addr) low = 0;
  size_t size = 0;
  return vex_elf_validate_layout(eh, ph, 0x4000, 0x1000, &low, &size);
}

int main(void) {
  ElfW(Ehdr) eh;
  ElfW(Phdr) ph[2];
  ElfW(Addr) low = 0;
  size_t size = 0;

  make_valid(&eh, ph);
  assert(vex_elf_validate_layout(&eh, ph, 0x4000, 0x1000, &low, &size));
  assert(low == 0x1000);
  assert(size == 0x3000);

  make_valid(&eh, ph);
  eh.e_ident[EI_CLASS] = VEX_ELF_NATIVE_CLASS == ELFCLASS64 ? ELFCLASS32 : ELFCLASS64;
  assert(!valid(&eh, ph));

  make_valid(&eh, ph);
  eh.e_type = ET_EXEC;
  assert(!valid(&eh, ph));

  make_valid(&eh, ph);
  eh.e_machine = EM_NONE;
  assert(!valid(&eh, ph));

  make_valid(&eh, ph);
  eh.e_phentsize--;
  assert(!valid(&eh, ph));

  make_valid(&eh, ph);
  eh.e_phoff = UINT64_MAX - 8;
  assert(!valid(&eh, ph));

  make_valid(&eh, ph);
  ph[0].p_filesz = ph[0].p_memsz + 1;
  assert(!valid(&eh, ph));

  make_valid(&eh, ph);
  ph[0].p_offset = 0x3000;
  ph[0].p_filesz = 0x2000;
  ph[0].p_memsz = 0x2000;
  assert(!valid(&eh, ph));

  make_valid(&eh, ph);
  ph[0].p_vaddr = 0x1001;
  assert(!valid(&eh, ph));

  make_valid(&eh, ph);
  ph[0].p_align = 3;
  assert(!valid(&eh, ph));

  make_valid(&eh, ph);
  ph[0].p_flags |= PF_W;
  assert(!valid(&eh, ph));

  make_valid(&eh, ph);
  ph[0].p_vaddr = (ElfW(Addr))~(ElfW(Addr))0 - 0x100;
  ph[0].p_memsz = 0x400;
  ph[0].p_filesz = 0;
  ph[0].p_offset = 0;
  ph[0].p_align = 1;
  assert(!valid(&eh, ph));

  make_valid(&eh, ph);
  ph[1].p_type = PT_NOTE;
  assert(!valid(&eh, ph));

  make_valid(&eh, ph);
  ph[1].p_vaddr = 0x8000;
  assert(!valid(&eh, ph));

  make_valid(&eh, ph);
  ph[1].p_filesz = 0;
  assert(!valid(&eh, ph));

  make_valid(&eh, ph);
  ph[1].p_type = PT_LOAD;
  assert(!valid(&eh, ph));

  puts("test_elf_image_validation: all tests passed");
  return 0;
}
