#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "../../loader/src/ptracer/proc_stat.h"

int main(void) {
  struct monitor_proc_stat parsed;

  /* comm contains spaces, a right parenthesis, and an embedded newline. */
  char valid[] =
      "4242 (zygote ) name\ncontinued) S 123 1 1 0 0 0 0 0 0 0 "
      "0 0 0 0 0 0 0 0 987654 0";
  assert(monitor_parse_proc_stat(valid, &parsed));
  assert(parsed.parent == 123);
  assert(parsed.starttime == 987654ULL);

  char malformed_parent[] =
      "4242 (zygote) S -1 1 1 0 0 0 0 0 0 0 "
      "0 0 0 0 0 0 0 0 987654";
  assert(!monitor_parse_proc_stat(malformed_parent, &parsed));

  char malformed_starttime[] =
      "4242 (zygote) S 123 1 1 0 0 0 0 0 0 0 "
      "0 0 0 0 0 0 0 0 -1";
  assert(!monitor_parse_proc_stat(malformed_starttime, &parsed));

  char truncated[] = "4242 (zygote) S 123";
  assert(!monitor_parse_proc_stat(truncated, &parsed));

  assert(!monitor_parse_proc_stat(valid, NULL));
  puts("proc stat parser tests passed");
  return 0;
}
