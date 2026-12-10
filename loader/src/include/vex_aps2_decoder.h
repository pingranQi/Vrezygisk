/* SPDX-License-Identifier: AGPL-3.0-only
 * /data/adb/modules/rezygisk/loader/src/include/vex_aps2_decoder.h
 *
 * Checked Android APS2 SLEB128 relocation stream decoder.
 */
#ifndef VEX_APS2_DECODER_H
#define VEX_APS2_DECODER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <limits.h>

#define VEX_APS2_GROUPED_BY_INFO 1u
#define VEX_APS2_GROUPED_BY_OFFSET_DELTA 2u
#define VEX_APS2_GROUPED_BY_ADDEND 4u
#define VEX_APS2_GROUP_HAS_ADDEND 8u
#define VEX_APS2_MAX_RELOCATIONS 1048576u

struct vex_aps2_reloc {
  uint64_t offset;
  uint64_t info;
  int64_t addend;
};

typedef bool (*vex_aps2_emit_fn)(const struct vex_aps2_reloc *reloc, void *opaque);

struct vex_aps2_reader {
  const uint8_t *data;
  size_t size;
  size_t pos;
};

static inline bool vex_aps2_read_sleb(struct vex_aps2_reader *reader, int64_t *out) {
  __int128 value = 0;
  unsigned shift = 0;
  for (unsigned i = 0; i < 10; ++i) {
    if (reader->pos >= reader->size) return false;
    uint8_t byte = reader->data[reader->pos++];
    value |= (__int128)(byte & 0x7fu) << shift;
    shift += 7;
    if ((byte & 0x80u) == 0) {
      if (byte & 0x40u) value |= -((__int128)1 << shift);
      if (value < INT64_MIN || value > INT64_MAX) return false;
      *out = (int64_t)value;
      return true;
    }
  }
  return false;
}

static inline bool vex_aps2_add_offset(uint64_t *value, int64_t delta) {
  if (delta < 0 || (uint64_t)delta > UINT64_MAX - *value) return false;
  *value += (uint64_t)delta;
  return true;
}

static inline bool vex_aps2_add_addend(int64_t *value, int64_t delta) {
  if ((delta > 0 && *value > INT64_MAX - delta) ||
      (delta < 0 && *value < INT64_MIN - delta))
    return false;
  *value += delta;
  return true;
}

static inline bool vex_aps2_decode(const uint8_t *data, size_t size, bool is_rela,
                                   vex_aps2_emit_fn emit, void *opaque) {
  if (!data || !emit || size < 5 ||
      data[0] != 'A' || data[1] != 'P' || data[2] != 'S' || data[3] != '2')
    return false;

  struct vex_aps2_reader reader = { .data = data, .size = size, .pos = 4 };
  int64_t signed_count = 0, signed_offset = 0;
  if (!vex_aps2_read_sleb(&reader, &signed_count) ||
      !vex_aps2_read_sleb(&reader, &signed_offset) ||
      signed_count < 0 || (uint64_t)signed_count > VEX_APS2_MAX_RELOCATIONS ||
      signed_offset < 0)
    return false;

  const size_t relocation_count = (size_t)signed_count;
  struct vex_aps2_reloc reloc = {
    .offset = (uint64_t)signed_offset, .info = 0, .addend = 0
  };
  size_t emitted = 0;

  while (emitted < relocation_count) {
    int64_t group_size_signed = 0, flags_signed = 0;
    if (!vex_aps2_read_sleb(&reader, &group_size_signed) ||
        !vex_aps2_read_sleb(&reader, &flags_signed) ||
        group_size_signed <= 0 ||
        (uint64_t)group_size_signed > relocation_count - emitted ||
        flags_signed < 0 || (flags_signed & ~15LL) != 0)
      return false;

    const size_t group_size = (size_t)group_size_signed;
    const unsigned flags = (unsigned)flags_signed;
    const bool grouped_info = (flags & VEX_APS2_GROUPED_BY_INFO) != 0;
    const bool grouped_offset = (flags & VEX_APS2_GROUPED_BY_OFFSET_DELTA) != 0;
    const bool grouped_addend = (flags & VEX_APS2_GROUPED_BY_ADDEND) != 0;
    const bool has_addend = (flags & VEX_APS2_GROUP_HAS_ADDEND) != 0;
    if (grouped_addend && !has_addend) return false;
    if (!is_rela && has_addend) return false;

    int64_t group_offset_delta = 0;
    if (grouped_offset &&
        !vex_aps2_read_sleb(&reader, &group_offset_delta))
      return false;
    if (grouped_info) {
      int64_t info = 0;
      if (!vex_aps2_read_sleb(&reader, &info)) return false;
      reloc.info = (uint64_t)info;
    }

    if (is_rela) {
      if (has_addend && grouped_addend) {
        int64_t delta = 0;
        if (!vex_aps2_read_sleb(&reader, &delta) ||
            !vex_aps2_add_addend(&reloc.addend, delta))
          return false;
      } else if (!has_addend) {
        reloc.addend = 0;
      }
    }

    for (size_t i = 0; i < group_size; ++i) {
      int64_t offset_delta = group_offset_delta;
      if (!grouped_offset &&
          !vex_aps2_read_sleb(&reader, &offset_delta))
        return false;
      if (!vex_aps2_add_offset(&reloc.offset, offset_delta)) return false;

      if (!grouped_info) {
        int64_t info = 0;
        if (!vex_aps2_read_sleb(&reader, &info)) return false;
        reloc.info = (uint64_t)info;
      }

      if (is_rela && has_addend && !grouped_addend) {
        int64_t delta = 0;
        if (!vex_aps2_read_sleb(&reader, &delta) ||
            !vex_aps2_add_addend(&reloc.addend, delta))
          return false;
      }

      if (!emit(&reloc, opaque)) return false;
      ++emitted;
    }
  }

  return reader.pos == reader.size;
}

#endif /* VEX_APS2_DECODER_H */
