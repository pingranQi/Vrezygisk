/* SPDX-License-Identifier: AGPL-3.0-only
 * /data/adb/modules/rezygisk/loader/src/include/vex_elf_version.h
 * Bounds-only validation for GNU ELF symbol-version metadata.
 * This does not perform version-aware symbol selection.
 */
#ifndef VEX_ELF_VERSION_H
#define VEX_ELF_VERSION_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#define VEX_ELF_VERSION_MAX_COUNT 65536u
#define VEX_ELF_VERSION_MAX_BYTES (16u * 1024u * 1024u)
struct vex_elf_verdef { uint16_t version, flags, index, count; uint32_t hash, aux, next; };
struct vex_elf_verdaux { uint32_t name, next; };
struct vex_elf_verneed { uint16_t version, count; uint32_t file, aux, next; };
struct vex_elf_vernaux { uint32_t hash; uint16_t flags, other; uint32_t name, next; };
static inline bool vex_elf_version_string(const char *s, size_t n, uint32_t o) {
  return s && o < n && memchr(s + o, '\0', n - o) != NULL;
}
static inline bool vex_elf_versym_index(const void *data, size_t size,
                                        size_t symbol_count, size_t symbol_index,
                                        uint16_t *out_index, bool *out_hidden) {
  if (!data || !out_index || !out_hidden || symbol_index >= symbol_count ||
      symbol_count > SIZE_MAX / sizeof(uint16_t) ||
      size != symbol_count * sizeof(uint16_t))
    return false;
  uint16_t raw;
  memcpy(&raw, (const uint8_t *)data + symbol_index * sizeof(raw), sizeof(raw));
  *out_index = raw & 0x7fffu;
  *out_hidden = (raw & 0x8000u) != 0;
  return true;
}
static inline bool vex_elf_validate_versym(const void *data, size_t size, size_t count) {
  return (data || size == 0) && count <= VEX_ELF_VERSION_MAX_COUNT &&
         count <= SIZE_MAX / sizeof(uint16_t) && size == count * sizeof(uint16_t);
}
static inline bool vex_elf_validate_verdef(const void *data, size_t size, size_t count,
                                            const char *strtab, size_t strsz) {
  if ((!data && size) || !strtab || count > VEX_ELF_VERSION_MAX_COUNT ||
      size > VEX_ELF_VERSION_MAX_BYTES || (count && size < sizeof(struct vex_elf_verdef))) return false;
  const uint8_t *b = (const uint8_t *)data; size_t off = 0;
  for (size_t i = 0; i < count; ++i) {
    if (off > size || sizeof(struct vex_elf_verdef) > size - off) return false;
    struct vex_elf_verdef v; memcpy(&v, b + off, sizeof(v));
    if (v.version != 1 || v.index == 0 || (v.index == 1 && (v.flags & 1u) == 0) || v.count == 0 ||
        v.aux < sizeof(v) || v.aux > size - off) return false;
    size_t ao = off + v.aux;
    for (uint16_t j = 0; j < v.count; ++j) {
      if (ao > size || sizeof(struct vex_elf_verdaux) > size - ao) return false;
      struct vex_elf_verdaux a; memcpy(&a, b + ao, sizeof(a));
      if (!vex_elf_version_string(strtab, strsz, a.name)) return false;
      if (j + 1 < v.count) {
        if (a.next < sizeof(a) || a.next > size - ao) return false;
        ao += a.next;
      } else if (a.next != 0) return false;
    }
    if (i + 1 < count) {
      if (v.next < sizeof(v) || v.next > size - off) return false;
      off += v.next;
    } else if (v.next != 0) return false;
  }
  return true;
}
static inline bool vex_elf_validate_verneed(const void *data, size_t size, size_t count,
                                             const char *strtab, size_t strsz) {
  if ((!data && size) || !strtab || count > VEX_ELF_VERSION_MAX_COUNT ||
      size > VEX_ELF_VERSION_MAX_BYTES || (count && size < sizeof(struct vex_elf_verneed))) return false;
  const uint8_t *b = (const uint8_t *)data; size_t off = 0;
  for (size_t i = 0; i < count; ++i) {
    if (off > size || sizeof(struct vex_elf_verneed) > size - off) return false;
    struct vex_elf_verneed v; memcpy(&v, b + off, sizeof(v));
    if (v.version != 1 || v.count == 0 ||
        !vex_elf_version_string(strtab, strsz, v.file) ||
        v.aux < sizeof(v) || v.aux > size - off) return false;
    size_t ao = off + v.aux;
    for (uint16_t j = 0; j < v.count; ++j) {
      if (ao > size || sizeof(struct vex_elf_vernaux) > size - ao) return false;
      struct vex_elf_vernaux a; memcpy(&a, b + ao, sizeof(a));
      if ((a.other & 0x7fffu) < 2 || !vex_elf_version_string(strtab, strsz, a.name)) return false;
      if (j + 1 < v.count) {
        if (a.next < sizeof(a) || a.next > size - ao) return false;
        ao += a.next;
      } else if (a.next != 0) return false;
    }
    if (i + 1 < count) {
      if (v.next < sizeof(v) || v.next > size - off) return false;
      off += v.next;
    } else if (v.next != 0) return false;
  }
  return true;
}
#endif
