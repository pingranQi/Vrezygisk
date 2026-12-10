/* SPDX-License-Identifier: AGPL-3.0-only
 * /data/adb/modules/rezygisk/loader/src/include/vex_elf_file_bounds.h
 * Bounded ELF file-table validation shared by runtime code and host tests.
 */
#ifndef VEX_ELF_FILE_BOUNDS_H
#define VEX_ELF_FILE_BOUNDS_H

#include <elf.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

static inline bool vex_elf_file_range_valid(uint64_t file_size,
                                             uint64_t offset,
                                             uint64_t length) {
  return offset <= file_size && length <= file_size - offset;
}

static inline bool vex_elf_section_table_valid(
    uint64_t file_size, uint64_t offset, uint16_t count, uint16_t entry_size,
    uint16_t string_index, size_t expected_entry_size) {
  /* A fully absent table is valid; extended numbering is intentionally unsupported. */
  if (offset == 0 && count == 0 && entry_size == 0)
    return string_index == SHN_UNDEF;
  if (offset == 0 || count == 0 || count == PN_XNUM ||
      entry_size != expected_entry_size || string_index == SHN_XINDEX ||
      (string_index != SHN_UNDEF && string_index >= count))
    return false;
  return vex_elf_file_range_valid(file_size, offset,
      (uint64_t)count * (uint64_t)expected_entry_size);
}

/* Validate hash-table index domains before exposing chain pointers. */
static inline bool vex_elf_sysv_hash_dynsym_valid(uint32_t nbucket,
                                                   uint32_t nchain,
                                                   size_t dynsym_count) {
  return nbucket != 0 && (uint64_t)nchain == (uint64_t)dynsym_count;
}

static inline bool vex_elf_gnu_hash_chain_valid(uint32_t symoffset,
                                                size_t chain_count,
                                                size_t dynsym_count) {
  return (size_t)symoffset <= dynsym_count &&
         chain_count >= dynsym_count - (size_t)symoffset;
}

static inline bool vex_elf_program_table_valid(
    uint64_t file_size, uint64_t offset, uint16_t count, uint16_t entry_size,
    size_t expected_entry_size) {
  if (offset == 0 && count == 0 && entry_size == 0) return true;
  if (offset == 0 || count == 0 || count == PN_XNUM ||
      entry_size != expected_entry_size)
    return false;
  return vex_elf_file_range_valid(file_size, offset,
      (uint64_t)count * (uint64_t)expected_entry_size);
}

#endif /* VEX_ELF_FILE_BOUNDS_H */
