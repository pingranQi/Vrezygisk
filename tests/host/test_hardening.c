#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "ipc_names.h"
#include "bootloop_guard.h"
#include "sys_bridge.h"

struct rela_record {
  uint64_t r_offset;
  uint64_t r_info;
  int64_t r_addend;
};

struct rela_vec {
  struct rela_record items[8];
  size_t count;
};

static void record_rela(uint64_t r_offset, uint64_t r_info,
                        int64_t r_addend, void *ctx) {
  struct rela_vec *vec = (struct rela_vec *)ctx;
  if (vec->count < 8) {
    vec->items[vec->count++] = (struct rela_record){ r_offset, r_info, r_addend };
  }
}

static void test_ipc_names(void) {
  char tok[RZ_IPC_TOKEN_LEN + 1];
  assert(rz_ipc_random_hex(tok));
  assert(strlen(tok) == RZ_IPC_TOKEN_LEN);
  assert(rz_ipc_is_valid_token(tok));
  assert(!rz_ipc_is_valid_token("bad!"));
  assert(!rz_ipc_is_valid_token("abc"));

  struct sockaddr_un addr;
  socklen_t len = rz_ipc_fill_abstract_addr(&addr, tok);
  assert(len > 0);
  assert(addr.sun_family == AF_UNIX);
  assert(addr.sun_path[0] == '\0');
  assert(memcmp(addr.sun_path + 1, tok, RZ_IPC_TOKEN_LEN) == 0);

  char dir[] = "/tmp/rz-ipc-test-XXXXXX";
  assert(mkdtemp(dir) != NULL);
  assert(rz_ipc_write_token(dir, ".ipc_cp", tok));

  char loaded[65] = { 0 };
  assert(rz_ipc_read_token(dir, ".ipc_cp", loaded, sizeof(loaded)));
  assert(strcmp(loaded, tok) == 0);

  char path[256];
  snprintf(path, sizeof(path), "%s/.ipc_cp", dir);
  unlink(path);
  rmdir(dir);
}

static void test_bootloop_guard(void) {
  char dir[] = "/tmp/rz-bl-test-XXXXXX";
  assert(mkdtemp(dir) != NULL);

  unsigned int attempts = 0;
  assert(!rz_bootloop_begin_boot(dir, &attempts));
  assert(attempts == 1);
  assert(!rz_bootloop_begin_boot(dir, &attempts));
  assert(attempts == 2);
  /* Third consecutive incomplete boot triggers safe mode. */
  assert(rz_bootloop_begin_boot(dir, &attempts));
  assert(attempts == 3);

  rz_bootloop_mark_healthy(dir);
  assert(!rz_bootloop_begin_boot(dir, &attempts));
  assert(attempts == 1);

  rz_bootloop_mark_healthy(dir);
  rmdir(dir);
}

static void test_sys_bridge_aps2(void) {
  /*
   * Minimal APS2 stream:
   * - num_relocs = 2
   * - base r_offset = 0x10
   * - group_size = 2
   * - group_flags = GROUPED_BY_INFO | GROUPED_BY_OFFSET_DELTA | GROUP_HAS_ADDEND
   * - r_offset_delta = 8
   * - r_info = 0x403 (R_AARCH64_RELATIVE-like)
   * - per-reloc addend deltas: +0x20, +0x10 (final addends 0x20, 0x30)
   */
  static const uint8_t aps2[] = {
    'A', 'P', 'S', '2',
    0x02, /* num_relocs = 2 */
    0x10, /* base r_offset = 0x10 */
    0x02, /* group_size = 2 */
    0x0b, /* flags: info(1) | offset_delta(2) | has_addend(8) */
    0x08, /* offset_delta = 8 */
    0x83, 0x08, /* r_info = 0x403 in ULEB128 */
    0x20, /* addend delta 1 = +0x20 */
    0x10, /* addend delta 2 = +0x10 */
  };

  struct rela_vec vec = { .count = 0 };
  ssize_t decoded = sys_bridge_decode_aps2(aps2, sizeof(aps2), record_rela, &vec);
  assert(decoded == 2);
  assert(vec.count == 2);
  assert(vec.items[0].r_offset == 0x18);
  assert(vec.items[0].r_info == 0x403);
  assert(vec.items[0].r_addend == 0x20);
  assert(vec.items[1].r_offset == 0x20);
  assert(vec.items[1].r_info == 0x403);
  assert(vec.items[1].r_addend == 0x30);

  /* Malformed header must fail cleanly. */
  static const uint8_t bad[] = { 'B', 'A', 'D', '!' };
  assert(sys_bridge_decode_aps2(bad, sizeof(bad), record_rela, &vec) == -1);
}

int main(void) {
  test_ipc_names();
  test_bootloop_guard();
  test_sys_bridge_aps2();
  printf("hardening host tests passed\n");
  return 0;
}
