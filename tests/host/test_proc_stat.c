#include <assert.h>
#include <stdio.h>
#include <unistd.h>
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

  /* Cross-check field indexing against the live host procfs record. */
  FILE *fp = fopen("/proc/self/stat", "r");
  assert(fp != NULL);
  char live[4096];
  size_t length = fread(live, 1, sizeof(live) - 1, fp);
  assert(!ferror(fp) && feof(fp) && length < sizeof(live) - 1);
  fclose(fp);
  live[length] = '\\0';
  assert(monitor_parse_proc_stat(live, &parsed));
  assert(parsed.parent == getppid());
  assert(parsed.starttime > 0);

  puts("proc stat parser tests passed");
  return 0;
}
