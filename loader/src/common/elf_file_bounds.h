/*
 * /data/adb/modules/rezygisk/loader/src/common/elf_file_bounds.h
 *
 * Overflow-safe bounds helpers for parsing on-disk ELF metadata.
 * These helpers only validate byte ranges; they do not resolve symbols.
 */
#ifndef REZYGISK_ELF_FILE_BOUNDS_H
#define REZYGISK_ELF_FILE_BOUNDS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

static inline bool elf_file_range_valid(size_t file_size, uint64_t offset,
                                        uint64_t length) {
  return offset <= (uint64_t)file_size &&
         length <= (uint64_t)file_size - offset;
}

static inline bool elf_file_table_valid(size_t file_size, uint64_t offset,
                                        uint64_t count, uint64_t entry_size,
                                        uint64_t minimum_entry_size) {
  if (entry_size == 0 || minimum_entry_size == 0 ||
      entry_size < minimum_entry_size ||
      count > UINT64_MAX / entry_size)
    return false;
  return elf_file_range_valid(file_size, offset, count * entry_size);
}

#endif /* REZYGISK_ELF_FILE_BOUNDS_H */
