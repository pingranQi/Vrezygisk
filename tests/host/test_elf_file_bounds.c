/*
 * /data/adb/modules/rezygisk/tests/host/test_elf_file_bounds.c
 * Host tests for overflow-safe on-disk ELF range validation.
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>

#include "../../loader/src/common/elf_file_bounds.h"

static void test_byte_ranges(void) {
  assert(elf_file_range_valid(128, 0, 128));
  assert(elf_file_range_valid(128, 127, 1));
  assert(elf_file_range_valid(128, 128, 0));
  assert(!elf_file_range_valid(128, 129, 0));
  assert(!elf_file_range_valid(128, 127, 2));
  assert(!elf_file_range_valid(128, UINT64_MAX, 1));
  assert(!elf_file_range_valid(128, UINT64_MAX - 3, 8));
}

static void test_tables(void) {
  assert(elf_file_table_valid(256, 64, 4, 16, 16));
  assert(elf_file_table_valid(256, 256, 0, 16, 16));
  assert(!elf_file_table_valid(256, 250, 1, 16, 16));
  assert(!elf_file_table_valid(256, 0, 4, 0, 16));
  assert(!elf_file_table_valid(256, 0, 4, 8, 16));
  assert(!elf_file_table_valid(256, 0, UINT64_MAX, 16, 16));
  assert(!elf_file_table_valid(256, UINT64_MAX - 7, 2, 8, 8));
}

static void test_32_bit_style_limits(void) {
  const size_t small_file = 4096;
  assert(elf_file_range_valid(small_file, 4095, 1));
  assert(!elf_file_range_valid(small_file, UINT32_MAX, 1));
  assert(!elf_file_table_valid(small_file, 0, UINT32_MAX, 16, 16));
}

int main(void) {
  test_byte_ranges();
  test_tables();
  test_32_bit_style_limits();
  puts("ELF file bounds host tests: PASS");
  return 0;
}
