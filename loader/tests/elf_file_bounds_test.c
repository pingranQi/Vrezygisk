/* SPDX-License-Identifier: AGPL-3.0-only
 * /data/adb/modules/rezygisk/loader/tests/elf_file_bounds_test.c
 */
#include <assert.h>
#include <elf.h>
#include <stdint.h>
#include <stdio.h>
#include "vex_elf_file_bounds.h"

int main(void) {
  const uint64_t file_size = 4096;
  const size_t shdr_size = sizeof(Elf64_Shdr);
  const size_t phdr_size = sizeof(Elf64_Phdr);

  assert(vex_elf_file_range_valid(file_size, 0, file_size));
  assert(vex_elf_file_range_valid(file_size, file_size, 0));
  assert(!vex_elf_file_range_valid(file_size, file_size, 1));
  assert(!vex_elf_file_range_valid(file_size, UINT64_MAX - 2, 8));

  assert(vex_elf_section_table_valid(file_size, 0, 0, 0, SHN_UNDEF, shdr_size));
  assert(vex_elf_section_table_valid(file_size, 64, 4, shdr_size, 1, shdr_size));
  assert(!vex_elf_section_table_valid(file_size, 64, 4, shdr_size - 1, 1, shdr_size));
  assert(!vex_elf_section_table_valid(file_size, 4000, 4, shdr_size, 1, shdr_size));
  assert(!vex_elf_section_table_valid(file_size, 64, 4, shdr_size, 4, shdr_size));
  assert(!vex_elf_section_table_valid(file_size, 64, 4, shdr_size, SHN_XINDEX, shdr_size));
  assert(!vex_elf_section_table_valid(file_size, 64, PN_XNUM, shdr_size, 1, shdr_size));
  assert(!vex_elf_section_table_valid(file_size, 64, 0, shdr_size, SHN_UNDEF, shdr_size));
  /* SHN_UNDEF means no section-name table and is valid. */

  assert(vex_elf_program_table_valid(file_size, 64, 4, phdr_size, phdr_size));
  assert(vex_elf_program_table_valid(file_size, 0, 0, 0, phdr_size));
  assert(!vex_elf_program_table_valid(file_size, 4000, 4, phdr_size, phdr_size));
  assert(!vex_elf_program_table_valid(file_size, 64, PN_XNUM, phdr_size, phdr_size));
  assert(!vex_elf_program_table_valid(file_size, 64, 4, phdr_size - 1, phdr_size));

  assert(vex_elf_sysv_hash_dynsym_valid(1, 6, 6));
  assert(!vex_elf_sysv_hash_dynsym_valid(0, 6, 6));
  assert(!vex_elf_sysv_hash_dynsym_valid(1, 5, 6));
  assert(!vex_elf_sysv_hash_dynsym_valid(1, 7, 6));

  assert(vex_elf_gnu_hash_chain_valid(1, 5, 6));
  assert(vex_elf_gnu_hash_chain_valid(6, 0, 6));
  assert(!vex_elf_gnu_hash_chain_valid(7, 0, 6));
  assert(!vex_elf_gnu_hash_chain_valid(2, 3, 6));

  puts("elf_file_bounds_test: all tests passed");
  return 0;
}
