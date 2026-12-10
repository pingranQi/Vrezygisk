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
#include <stdlib.h>
#include <string.h>
#define VEX_ELF_VERSION_MAX_COUNT 65536u
#define VEX_ELF_VERSION_MAX_BYTES (16u * 1024u * 1024u)
struct vex_elf_verdef { uint16_t version, flags, index, count; uint32_t hash, aux, next; };
struct vex_elf_verdaux { uint32_t name, next; };
struct vex_elf_verneed { uint16_t version, count; uint32_t file, aux, next; };
struct vex_elf_vernaux { uint32_t hash; uint16_t flags, other; uint32_t name, next; };
static inline bool vex_elf_version_string(const char *s, size_t n, uint32_t o) {
  return s && o < n && s[o] != '\0' &&
         memchr(s + o, '\0', n - o) != NULL;
}
/* ELF hash used by GNU version records (SysV hash algorithm). */
static inline uint32_t vex_elf_version_hash(const char *s) {
  uint32_t h = 0;
  if (!s) return 0;
  while (*s) {
    h = (h << 4) + (uint8_t)*s++;
    uint32_t high = h & 0xf0000000u;
    if (high) h ^= high >> 24;
    h &= ~high;
  }
  return h;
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
  if (raw >= 0xff00u) return false; /* VER_NDX_LORESERVE */
  *out_index = raw & 0x7fffu;
  *out_hidden = (raw & 0x8000u) != 0;
  if (*out_hidden && *out_index < 2) return false;
  return true;
}
static inline bool vex_elf_validate_versym(const void *data, size_t size, size_t count) {
  if ((!data && size != 0) || count > VEX_ELF_VERSION_MAX_COUNT ||
      count > SIZE_MAX / sizeof(uint16_t) || size != count * sizeof(uint16_t))
    return false;
  const uint8_t *bytes = (const uint8_t *)data;
  for (size_t i = 0; i < count; ++i) {
    uint16_t raw;
    memcpy(&raw, bytes + i * sizeof(raw), sizeof(raw));
    if (raw >= 0xff00u ||
        ((raw & 0x8000u) != 0 && (raw & 0x7fffu) < 2))
      return false; /* reserved raw index or hidden local/global */
  }
  return true;
}
static inline bool vex_elf_validate_verdef(const void *data, size_t size, size_t count,
                                            const char *strtab, size_t strsz) {
  if ((!data && size) || !strtab || count > VEX_ELF_VERSION_MAX_COUNT ||
      size > VEX_ELF_VERSION_MAX_BYTES || (count && size < sizeof(struct vex_elf_verdef))) return false;
  const uint8_t *b = (const uint8_t *)data; size_t off = 0;
  for (size_t i = 0; i < count; ++i) {
    if (off > size || sizeof(struct vex_elf_verdef) > size - off) return false;
    struct vex_elf_verdef v; memcpy(&v, b + off, sizeof(v));
    if (v.version != 1 || v.index == 0 || v.index >= 0xff00u ||
        (v.flags & ~3u) != 0 || (v.index == 1) != ((v.flags & 1u) != 0) ||
        v.count == 0 || v.aux < sizeof(v) || v.aux > size - off) return false;
    size_t ao = off + v.aux;
    uint32_t primary_name = 0;
    for (uint16_t j = 0; j < v.count; ++j) {
      if (ao > size || sizeof(struct vex_elf_verdaux) > size - ao) return false;
      struct vex_elf_verdaux a; memcpy(&a, b + ao, sizeof(a));
      if (!vex_elf_version_string(strtab, strsz, a.name)) return false;
      if (j == 0) primary_name = a.name;
      if (j + 1 < v.count) {
        if (a.next < sizeof(a) || a.next > size - ao) return false;
        ao += a.next;
      } else if (a.next != 0) return false;
    }
    if (v.hash != vex_elf_version_hash(strtab + primary_name)) return false;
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
      uint16_t version_index = (uint16_t)(a.other & 0x7fffu);
      if (version_index < 2 || a.other >= 0xff00u ||
          (a.flags & ~6u) != 0 ||
          !vex_elf_version_string(strtab, strsz, a.name) ||
          a.hash != vex_elf_version_hash(strtab + a.name)) return false;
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
/* Every vn_file must name one of the DT_NEEDED strings. Use a bounded
 * open-addressed hash set to avoid quadratic work on adversarial dynstr data. */
static inline bool vex_elf_verneed_files_match_needed(
    const void *data, size_t size, size_t count,
    const char *strtab, size_t strsz,
    const size_t *needed_offsets, size_t needed_count) {
  if (!vex_elf_validate_verneed(data, size, count, strtab, strsz) ||
      (needed_count != 0 && !needed_offsets)) return false;
  if (count == 0) return true;
  if (needed_count == 0 || needed_count > SIZE_MAX / 2) return false;

  size_t capacity = 1;
  while (capacity < needed_count * 2) {
    if (capacity > SIZE_MAX / 2) return false;
    capacity *= 2;
  }
  struct vex_elf_needed_name_slot {
    uint32_t hash;
    size_t offset;
    bool used;
  };
  struct vex_elf_needed_name_slot *slots =
      (struct vex_elf_needed_name_slot *)calloc(capacity, sizeof(*slots));
  if (!slots) return false;

  bool ok = false;
  for (size_t i = 0; i < needed_count; ++i) {
    size_t name_offset = needed_offsets[i];
    if (name_offset > UINT32_MAX ||
        !vex_elf_version_string(strtab, strsz, (uint32_t)name_offset))
      goto cleanup;
    uint32_t hash = vex_elf_version_hash(strtab + name_offset);
    size_t slot = (size_t)hash & (capacity - 1);
    while (slots[slot].used) {
      if (slots[slot].hash == hash &&
          strcmp(strtab + slots[slot].offset, strtab + name_offset) == 0)
        break; /* duplicate DT_NEEDED strings are valid */
      slot = (slot + 1) & (capacity - 1);
    }
    slots[slot].used = true;
    slots[slot].hash = hash;
    slots[slot].offset = name_offset;
  }

  const uint8_t *b = (const uint8_t *)data;
  size_t off = 0;
  for (size_t i = 0; i < count; ++i) {
    struct vex_elf_verneed need;
    memcpy(&need, b + off, sizeof(need));
    const char *required_file = strtab + need.file;
    uint32_t hash = vex_elf_version_hash(required_file);
    size_t slot = (size_t)hash & (capacity - 1);
    bool matched = false;
    while (slots[slot].used) {
      if (slots[slot].hash == hash &&
          strcmp(strtab + slots[slot].offset, required_file) == 0) {
        matched = true;
        break;
      }
      slot = (slot + 1) & (capacity - 1);
    }
    if (!matched) goto cleanup;
    if (i + 1 < count) off += need.next;
  }
  ok = true;

cleanup:
  free(slots);
  return ok;
}

/* Build a unique index set for the version records in this object. */
static inline bool vex_elf_collect_verneed_indices(
    const void *data, size_t size, size_t count,
    const char *strtab, size_t strsz,
    uint8_t *indices, size_t index_capacity) {
  if (!indices || !vex_elf_validate_verneed(data, size, count, strtab, strsz))
    return false;
  const uint8_t *b = (const uint8_t *)data;
  size_t off = 0;
  for (size_t i = 0; i < count; ++i) {
    struct vex_elf_verneed need;
    memcpy(&need, b + off, sizeof(need));
    size_t ao = off + need.aux;
    for (uint16_t j = 0; j < need.count; ++j) {
      struct vex_elf_vernaux aux;
      memcpy(&aux, b + ao, sizeof(aux));
      uint16_t index = (uint16_t)(aux.other & 0x7fffu);
      if (index < 2 || index >= index_capacity || indices[index])
        return false;
      indices[index] = 1;
      if (j + 1 < need.count) ao += aux.next;
    }
    if (i + 1 < count) off += need.next;
  }
  return true;
}

static inline bool vex_elf_collect_verdef_indices(
    const void *data, size_t size, size_t count,
    const char *strtab, size_t strsz,
    uint8_t *indices, size_t index_capacity) {
  if (!indices || !vex_elf_validate_verdef(data, size, count, strtab, strsz))
    return false;
  const uint8_t *b = (const uint8_t *)data;
  size_t off = 0;
  for (size_t i = 0; i < count; ++i) {
    struct vex_elf_verdef def;
    memcpy(&def, b + off, sizeof(def));
    if (def.index >= index_capacity || indices[def.index]) return false;
    indices[def.index] = 1;
    if (i + 1 < count) off += def.next;
  }
  return true;
}

/* Resolved VERNEED record; offsets refer to the source DT_STRTAB. */
struct vex_elf_version_requirement {
  uint32_t file_offset;
  uint32_t name_offset;
  uint32_t hash;
  uint16_t flags;
  uint16_t index;
};

/* Resolve exactly one Vernaux by its masked VERSYM index. */
static inline bool vex_elf_find_verneed(const void *data, size_t size,
                                        size_t count, const char *strtab,
                                        size_t strsz, uint16_t index,
                                        struct vex_elf_version_requirement *out) {
  if (!out || index < 2 ||
      !vex_elf_validate_verneed(data, size, count, strtab, strsz)) return false;
  const uint8_t *b = (const uint8_t *)data;
  size_t off = 0, matches = 0;
  struct vex_elf_version_requirement found = {0};
  for (size_t i = 0; i < count; ++i) {
    struct vex_elf_verneed need;
    memcpy(&need, b + off, sizeof(need));
    size_t ao = off + need.aux;
    for (uint16_t j = 0; j < need.count; ++j) {
      struct vex_elf_vernaux aux;
      memcpy(&aux, b + ao, sizeof(aux));
      if ((aux.other & 0x7fffu) == index) {
        found.file_offset = need.file;
        found.name_offset = aux.name;
        found.hash = aux.hash;
        found.flags = aux.flags;
        found.index = index;
        ++matches;
      }
      if (j + 1 < need.count) ao += aux.next;
    }
    if (i + 1 < count) off += need.next;
  }
  if (matches != 1) return false;
  *out = found;
  return true;
}

/* Match a dependency VERDEF by GNU version hash AND primary version name.
 * VER_FLG_BASE records are intentionally not treated as ordinary versions. */
static inline bool vex_elf_find_verdef(const void *data, size_t size,
                                       size_t count, const char *strtab,
                                       size_t strsz, uint32_t required_hash,
                                       const char *required_name,
                                       uint16_t *out_index) {
  if (!required_name || !*required_name || !out_index ||
      !vex_elf_validate_verdef(data, size, count, strtab, strsz)) return false;
  const uint8_t *b = (const uint8_t *)data;
  size_t off = 0, matches = 0;
  uint16_t found_index = 0;
  for (size_t i = 0; i < count; ++i) {
    struct vex_elf_verdef def;
    memcpy(&def, b + off, sizeof(def));
    struct vex_elf_verdaux aux;
    memcpy(&aux, b + off + def.aux, sizeof(aux));
    if ((def.flags & 1u) == 0 && def.hash == required_hash &&
        strcmp(strtab + aux.name, required_name) == 0) {
      found_index = def.index;
      ++matches;
    }
    if (i + 1 < count) off += def.next;
  }
  if (matches != 1) return false;
  *out_index = found_index;
  return true;
}


/*
 * Resolve a requested VERNEED identity in one provider's VERDEF namespace.
 * A valid provider that does not define the requested version uses GLOBAL
 * index 1, matching Bionic's find_verdef_version_index() behavior.
 * A provider with no version table is handled separately by the caller.
 */
static inline bool vex_elf_find_verdef_or_global(
    const void *data, size_t size, size_t count, const char *strtab,
    size_t strsz, uint32_t required_hash, const char *required_name,
    uint16_t *out_index) {
  if (!required_name || !*required_name || !out_index ||
      !vex_elf_validate_verdef(data, size, count, strtab, strsz))
    return false;

  const uint8_t *b = (const uint8_t *)data;
  size_t off = 0, matches = 0;
  uint16_t found_index = 1u; /* VER_NDX_GLOBAL fallback */
  for (size_t i = 0; i < count; ++i) {
    struct vex_elf_verdef def;
    memcpy(&def, b + off, sizeof(def));
    struct vex_elf_verdaux aux;
    memcpy(&aux, b + off + def.aux, sizeof(aux));
    if ((def.flags & 1u) == 0 && def.hash == required_hash &&
        strcmp(strtab + aux.name, required_name) == 0) {
      found_index = def.index;
      ++matches;
    }
    if (i + 1 < count) off += def.next;
  }
  if (matches > 1) return false;
  *out_index = found_index;
  return true;
}

/*
 * Android Bionic provider-side VERSYM rule:
 * - A provider without DT_VERSYM has no version constraints: any request fits.
 * - A versioned request uses the provider's matching VERDEF index; if absent,
 *   caller passes VER_NDX_GLOBAL (1), which only matches unversioned globals.
 * - An unversioned request accepts any non-hidden provider version.
 * The VERSYM hidden bit is ignored for an explicit version index comparison.
 */
static inline bool vex_elf_bionic_version_matches(
    bool provider_has_versym, uint16_t provider_versym_raw,
    bool request_is_versioned, uint16_t expected_provider_index) {
  if (!provider_has_versym) return true;
  if (provider_versym_raw >= 0xff00u) return false;

  uint16_t index = provider_versym_raw & 0x7fffu;
  bool hidden = (provider_versym_raw & 0x8000u) != 0;
  if (request_is_versioned)
    return expected_provider_index >= 1u &&
           index == expected_provider_index;
  return index >= 1u && !hidden;
}


/* Runtime lookup policy helpers. STV_* and STB_* numeric values are ABI-stable. */
static inline bool vex_elf_symbol_binding_exported(uint8_t binding) {
  return binding == 1u /* STB_GLOBAL */ || binding == 2u /* STB_WEAK */;
}
static inline bool vex_elf_symbol_visibility_exported(uint8_t visibility) {
  return visibility == 0u /* STV_DEFAULT */ ||
         visibility == 3u /* STV_PROTECTED */;
}
static inline bool vex_elf_symbol_type_lookup_supported(uint8_t type) {
  return type == 0u /* STT_NOTYPE */ || type == 1u /* STT_OBJECT */ ||
         type == 2u /* STT_FUNC */;
}

/*
 * Match one provider dynsym entry against a versioned or unversioned request.
 * For a versioned request, exact version index/hash/name are mandatory;
 * the VERSYM hidden bit does not block an explicit version lookup.
 * For an unversioned request, only an unversioned entry or a non-hidden
 * default version is eligible. A provider without version metadata cannot
 * satisfy an explicitly versioned request in this conservative loader.
 */
static inline bool vex_elf_symbol_version_matches(
    bool provider_has_versym, uint16_t provider_versym_raw,
    uint16_t provider_verdef_index, uint32_t provider_verdef_hash,
    const char *provider_verdef_name, bool request_is_versioned,
    uint32_t requested_hash, const char *requested_name) {
  if (!provider_has_versym)
    return !request_is_versioned;
  if (provider_versym_raw >= 0xff00u ||
      ((provider_versym_raw & 0x8000u) != 0 &&
       (provider_versym_raw & 0x7fffu) < 2u))
    return false;

  uint16_t index = provider_versym_raw & 0x7fffu;
  bool hidden = (provider_versym_raw & 0x8000u) != 0;
  if (request_is_versioned) {
    return index >= 2u && provider_verdef_index == index &&
           provider_verdef_name != NULL && requested_name != NULL &&
           provider_verdef_hash == requested_hash &&
           strcmp(provider_verdef_name, requested_name) == 0;
  }

  if (index == 1u) return !hidden;
  return index >= 2u && !hidden && provider_verdef_index == index &&
         provider_verdef_name != NULL && *provider_verdef_name != '\0';
}

#endif
