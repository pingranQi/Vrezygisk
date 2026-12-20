#define _GNU_SOURCE
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../src/injector/app_policy.h"

static void write_policy(int dirfd, const char *text) {
  int fd = openat(dirfd, "rezygisk_apps.conf", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  assert(fd >= 0);
  size_t len = strlen(text);
  assert(write(fd, text, len) == (ssize_t)len);
  close(fd);
}

int main(void) {
  char path[] = "/data/local/tmp/rz-app-policy-XXXXXX";
  assert(mkdtemp(path) != NULL);
  int dirfd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  assert(dirfd >= 0);

  struct rz_app_policy p;

  /* Missing file preserves legacy allow-all behavior. */
  assert(rz_app_policy_load(dirfd, &p));
  assert(rz_app_policy_match(&p, "com.example.any"));
  rz_app_policy_free(&p);

  write_policy(dirfd, "# exact package matching\nmode=allow\ncom.example.alpha\ncom.example.beta\n");
  assert(rz_app_policy_load(dirfd, &p));
  assert(rz_app_policy_match(&p, "com.example.alpha"));
  assert(!rz_app_policy_match(&p, "com.example.alpha:remote"));
  assert(!rz_app_policy_match(&p, "com.example.other"));
  assert(!rz_app_policy_match(&p, NULL));
  rz_app_policy_free(&p);

  write_policy(dirfd, "mode=deny\ncom.example.blocked\n");
  assert(rz_app_policy_load(dirfd, &p));
  assert(!rz_app_policy_match(&p, "com.example.blocked"));
  assert(rz_app_policy_match(&p, "com.example.allowed"));
  rz_app_policy_free(&p);

  write_policy(dirfd, "mode=allow\nnot a package\n");
  assert(!rz_app_policy_load(dirfd, &p));
  assert(rz_app_policy_match(&p, "com.example.failopen"));
  rz_app_policy_free(&p);

  write_policy(dirfd, "mode=allow\n");
  assert(rz_app_policy_load(dirfd, &p));
  assert(!rz_app_policy_match(&p, "com.example.any"));
  rz_app_policy_free(&p);

  unlinkat(dirfd, "rezygisk_apps.conf", 0);
  close(dirfd);
  rmdir(path);
  puts("app policy tests passed");
  return 0;
}
