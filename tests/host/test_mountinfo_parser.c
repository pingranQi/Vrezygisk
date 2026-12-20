#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "mountinfo_parser.h"

int main(void) {
  char line[] = "15 14 0:42 /adb/modules/My\\040Mod /data/adb/modules/My\\040Mod rw,relatime shared:1 - overlay /dev/block/loop14 rw";
  char root[4096], target[4096], type[128], source[4096];
  unsigned int id = 0;
  bool shared = false, master = false, unbindable = false;

  assert(mountinfo_parse_propagation(line, &shared, &master, &unbindable));
  assert(shared && !master && !unbindable);
  assert(mountinfo_split_line(line, &id, root, sizeof(root),
                              target, sizeof(target), type, sizeof(type),
                              source, sizeof(source)));
  assert(id == 15);
  assert(strcmp(root, "/adb/modules/My Mod") == 0);
  assert(strcmp(target, "/data/adb/modules/My Mod") == 0);
  assert(strcmp(type, "overlay") == 0);
  assert(strcmp(source, "/dev/block/loop14") == 0);

  char slave_line[] = "21 1 0:31 / /mnt/test rw,relatime master:7 - tmpfs tmpfs rw";
  assert(mountinfo_parse_propagation(slave_line, &shared, &master, &unbindable));
  assert(!shared && master && !unbindable);

  char unbindable_line[] = "22 1 0:32 / /mnt/private rw unbindable - tmpfs tmpfs rw";
  assert(mountinfo_parse_propagation(unbindable_line, &shared, &master, &unbindable));
  assert(!shared && !master && unbindable);

  char private_line[] = "23 1 0:33 / /mnt/private rw - tmpfs tmpfs rw";
  assert(mountinfo_parse_propagation(private_line, &shared, &master, &unbindable));
  assert(!shared && !master && !unbindable);

  /* Long root/mountpoint fields must not be constrained by the tag buffer. */
  char long_root[201], long_target[201], long_line[1024];
  memset(long_root, 'r', sizeof(long_root) - 1);
  long_root[sizeof(long_root) - 1] = '\0';
  memset(long_target, 't', sizeof(long_target) - 1);
  long_target[sizeof(long_target) - 1] = '\0';
  int long_len = snprintf(long_line, sizeof(long_line),
      "24 1 0:34 /%s /%s rw shared:3 - tmpfs tmpfs rw",
      long_root, long_target);
  assert(long_len > 0 && (size_t)long_len < sizeof(long_line));
  assert(mountinfo_parse_propagation(long_line, &shared, &master, &unbindable));
  assert(shared && !master && !unbindable);

  assert(mountinfo_path_at_or_under("/data/adb/modules", "/data/adb/modules"));
  assert(mountinfo_path_at_or_under("/data/adb/modules/x", "/data/adb/modules"));
  assert(!mountinfo_path_at_or_under("/data/adb/modules_extra/x", "/data/adb/modules"));
  assert(!mountinfo_path_at_or_under("/system", "/data/adb/modules"));

  char malformed[] = "15 14 0:42 / /data/adb/modules rw";
  assert(!mountinfo_parse_propagation(malformed, &shared, &master, &unbindable));
  assert(!mountinfo_split_line(malformed, &id, root, sizeof(root),
                               target, sizeof(target), type, sizeof(type),
                               source, sizeof(source)));
  puts("test_mountinfo_parser: all tests passed");
  return 0;
}
