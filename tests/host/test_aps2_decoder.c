/* SPDX-License-Identifier: AGPL-3.0-only
 * /data/adb/modules/rezygisk/tests/host/test_aps2_decoder.c
 */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#include "vex_aps2_decoder.h"

struct capture { struct vex_aps2_reloc r[8]; size_t n; };
static bool save(const struct vex_aps2_reloc *r, void *opaque) {
  struct capture *c = (struct capture *)opaque;
  if (c->n >= 8) return false;
  c->r[c->n++] = *r;
  return true;
}

int main(void) {
  /* APS2: count=2, initial offset=0x1000, one group:
   * size=2, grouped-by-info + grouped-offset-delta, delta=8, info=1.
   */
  const uint8_t rel_stream[] = {
    'A','P','S','2', 2, 0x80, 0x20, 2, 3, 8, 1
  };
  struct capture c = {0};
  assert(vex_aps2_decode(rel_stream, sizeof(rel_stream), false, save, &c));
  assert(c.n == 2 && c.r[0].offset == 0x1008 && c.r[1].offset == 0x1010);
  assert(c.r[0].info == 1 && c.r[1].info == 1);

  /* RELA: two individual addend deltas. */
  const uint8_t rela_stream[] = {
    'A','P','S','2', 2, 0x80, 0x20, 2, 8,
    8, 1, 5, 8, 1, 0x7b
  };
  c = (struct capture){0};
  assert(vex_aps2_decode(rela_stream, sizeof(rela_stream), true, save, &c));
  assert(c.n == 2 && c.r[0].addend == 5 && c.r[1].addend == 10);

  c = (struct capture){0};
  assert(!vex_aps2_decode(rela_stream, sizeof(rela_stream) - 1, true, save, &c));
  const uint8_t bad_magic[] = {'N','O','P','E',0};
  assert(!vex_aps2_decode(bad_magic, sizeof(bad_magic), true, save, &c));
  const uint8_t bad_group[] = {'A','P','S','2',1,0,0,0};
  assert(!vex_aps2_decode(bad_group, sizeof(bad_group), true, save, &c));

  puts("test_aps2_decoder: all tests passed");
  return 0;
}
