/* SPDX-License-Identifier: AGPL-3.0-only
 * /data/adb/modules/rezygisk/loader/src/include/vex_relr_decoder.h
 *
 * Bounds-checked ELF RELR bitmap decoder. The caller validates each decoded
 * relocation target against its mapped PT_LOAD permissions.
 */
#ifndef VEX_RELR_DECODER_H
#define VEX_RELR_DECODER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <limits.h>

typedef bool (*vex_relr_emit_fn)(uint64_t offset, void *opaque);

struct vex_relr_decoder {
  uint64_t base;
  bool have_base;
};

static inline bool vex_relr_decode_entry(struct vex_relr_decoder *state,
                                         uint64_t entry, size_t word_size,
                                         vex_relr_emit_fn emit, void *opaque) {
  if (!state || !emit || (word_size != 4 && word_size != 8)) return false;
  const unsigned bits = (unsigned)(word_size * 8);
  if ((entry & 1u) == 0) {
    if ((entry & (word_size - 1u)) != 0 ||
        entry > UINT64_MAX - word_size || !emit(entry, opaque))
      return false;
    state->base = entry + word_size;
    state->have_base = true;
    return true;
  }

  if (!state->have_base) return false;
  const uint64_t bitmap = entry >> 1;
  for (unsigned bit = 0; bit < bits - 1; ++bit) {
    if ((bitmap & (UINT64_C(1) << bit)) == 0) continue;
    uint64_t delta = (uint64_t)bit * word_size;
    if (state->base > UINT64_MAX - delta ||
        !emit(state->base + delta, opaque))
      return false;
  }

  const uint64_t advance = (uint64_t)(bits - 1) * word_size;
  if (state->base > UINT64_MAX - advance) return false;
  state->base += advance;
  return true;
}

#endif /* VEX_RELR_DECODER_H */
