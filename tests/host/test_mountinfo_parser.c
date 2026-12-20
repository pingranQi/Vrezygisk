#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "mountinfo_parser.h"

static bool parse(char *line, unsigned int *id,
                  char *root, char *target, char *type, char *source) {
  return mountinfo_split_line(line, id, root, 4096, target, 4096,
                              type, 128, source, 4096);
}

int main(void) {
  char line[] = "15 14 0:42 /adb/modules/My\\040Mod /data/adb/modules/My\\040Mod rw,relatime shared:1 - overlay /dev/block/loop14 rw";
  char root[4096], target[4096], type[128], source[4096];
  unsigned int id = 0;

  assert(parse(line, &id, root, target, type, source));
  assert(id == 15);
  assert(strcmp(root, "/adb/modules/My Mod") == 0);
  assert(strcmp(target, "/data/adb/modules/My Mod") == 0);
  assert(strcmp(type, "overlay") == 0);
  assert(strcmp(source, "/dev/block/loop14") == 0);

  assert(mountinfo_path_at_or_under("/data/adb/modules", "/data/adb/modules"));
  assert(mountinfo_path_at_or_under("/data/adb/modules/x", "/data/adb/modules"));
  assert(!mountinfo_path_at_or_under("/data/adb/modules_extra/x", "/data/adb/modules"));
  assert(!mountinfo_path_at_or_under("/system", "/data/adb/modules"));

  char tabs[] = "16\t15\t7:0\t/\t/vendor rw\tshared:2 - ext4 /dev/block/dm-0 rw";
  assert(parse(tabs, &id, root, target, type, source));
  assert(id == 16 && strcmp(target, "/vendor") == 0);

  char bad_parent[] = "15 x 0:42 / /data/adb/modules rw - overlay /dev/block/loop14 rw";
  assert(!parse(bad_parent, &id, root, target, type, source));

  char bad_device[] = "15 14 x:42 / /data/adb/modules rw - overlay /dev/block/loop14 rw";
  assert(!parse(bad_device, &id, root, target, type, source));

  char bad_device_overflow[] = "15 14 42949672960:42 / /data/adb/modules rw - overlay /dev/block/loop14 rw";
  assert(!parse(bad_device_overflow, &id, root, target, type, source));

  char missing_mount_options[] = "15 14 0:42 / /data/adb/modules - overlay /dev/block/loop14 rw";
  assert(!parse(missing_mount_options, &id, root, target, type, source));

  char bad_id[] = "42949672960 14 0:42 / /data/adb/modules rw - overlay /dev/block/loop14 rw";
  assert(!parse(bad_id, &id, root, target, type, source));

  char malformed[] = "15 14 0:42 / /data/adb/modules rw";
  assert(!parse(malformed, &id, root, target, type, source));

  puts("test_mountinfo_parser: all tests passed");
  return 0;
}
