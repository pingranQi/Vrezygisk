#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "mountinfo_parser.h"

int main(void) {
  char line[] = "15 14 0:42 /adb/modules/My\\040Mod /data/adb/modules/My\\040Mod rw,relatime shared:1 - overlay /dev/block/loop14 rw";
  char root[4096], target[4096], type[128], source[4096];
  unsigned int id = 0;

  assert(mountinfo_split_line(line, &id, root, sizeof(root),
                              target, sizeof(target), type, sizeof(type),
                              source, sizeof(source)));
  assert(id == 15);
  assert(strcmp(root, "/adb/modules/My Mod") == 0);
  assert(strcmp(target, "/data/adb/modules/My Mod") == 0);
  assert(strcmp(type, "overlay") == 0);
  assert(strcmp(source, "/dev/block/loop14") == 0);

  assert(mountinfo_path_at_or_under("/data/adb/modules", "/data/adb/modules"));
  assert(mountinfo_path_at_or_under("/data/adb/modules/x", "/data/adb/modules"));
  assert(!mountinfo_path_at_or_under("/data/adb/modules_extra/x", "/data/adb/modules"));
  assert(!mountinfo_path_at_or_under("/system", "/data/adb/modules"));

  char malformed[] = "15 14 0:42 / /data/adb/modules rw";
  assert(!mountinfo_split_line(malformed, &id, root, sizeof(root),
                               target, sizeof(target), type, sizeof(type),
                               source, sizeof(source)));
  puts("test_mountinfo_parser: all tests passed");
  return 0;
}
