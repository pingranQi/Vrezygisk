/* SPDX-License-Identifier: AGPL-3.0-only
 * /data/adb/modules/rezygisk/tests/host/test_relr_decoder.c
 */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#include "vex_relr_decoder.h"

struct offsets { uint64_t values[16]; size_t count; };
static bool collect(uint64_t offset, void *opaque) {
  struct offsets *out = (struct offsets *)opaque;
  if (out->count >= sizeof(out->values) / sizeof(out->values[0])) return false;
  out->values[out->count++] = offset;
  return true;
}

int main(void) {
  struct vex_relr_decoder d = {0};
  struct offsets out = {0};

  /* Direct address followed by a bitmap: bits 0 and 2 relocate two words. */
  assert(vex_relr_decode_entry(&d, 0x1000, 8, collect, &out));
  assert(vex_relr_decode_entry(&d, 1u | (1u << 1) | (1u << 3), 8, collect, &out));
  assert(out.count == 3);
  assert(out.values[0] == 0x1000);
  assert(out.values[1] == 0x1008);
  assert(out.values[2] == 0x1018);

  /* A second direct entry resets the bitmap base. */
  assert(vex_relr_decode_entry(&d, 0x2000, 8, collect, &out));
  assert(out.count == 4 && out.values[3] == 0x2000);

  /* 32-bit RELR uses 31 bitmap bits and four-byte words. */
  d = (struct vex_relr_decoder){0};
  out = (struct offsets){0};
  assert(vex_relr_decode_entry(&d, 0x400, 4, collect, &out));
  assert(vex_relr_decode_entry(&d, 1u | (1u << 1) | (1u << 4), 4, collect, &out));
  assert(out.count == 3);
  assert(out.values[0] == 0x400 && out.values[1] == 0x404 && out.values[2] == 0x410);

  d = (struct vex_relr_decoder){0};
  assert(!vex_relr_decode_entry(&d, 1, 8, collect, &out)); /* bitmap before base */
  assert(!vex_relr_decode_entry(&d, 0x1001, 8, collect, &out)); /* unaligned */
  assert(!vex_relr_decode_entry(&d, UINT64_MAX - 7, 8, collect, &out)); /* overflow */

  puts("test_relr_decoder: all tests passed");
  return 0;
}
