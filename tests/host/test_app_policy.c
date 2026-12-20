#define _GNU_SOURCE
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "app_policy.h"

static void write_config(int dirfd, const void *data, size_t size) {
  int fd = openat(dirfd, "rezygisk_apps.conf",
                  O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  assert(fd >= 0);
  const unsigned char *p = data;
  size_t off = 0;
  while (off < size) {
    ssize_t n = write(fd, p + off, size - off);
    assert(n > 0);
    off += (size_t)n;
  }
  close(fd);
}

static void reset_config(int dirfd) {
  unlinkat(dirfd, "rezygisk_apps.conf", 0);
}

static void test_missing_file_is_allow_all(int dirfd) {
  struct rz_app_policy p;
  assert(rz_app_policy_load(dirfd, &p));
  assert(p.mode == RZ_APP_POLICY_ALL);
  assert(rz_app_policy_match(&p, "com.example.app"));
  assert(rz_app_policy_match(&p, NULL));
  rz_app_policy_free(&p);
}

static void test_allow_and_deny_modes(int dirfd) {
  struct rz_app_policy p;
  const char allow[] = "# comment\n mode=allow \ncom.example.app\ncom.example.second\n";
  write_config(dirfd, allow, sizeof(allow) - 1);
  assert(rz_app_policy_load(dirfd, &p));
  assert(p.mode == RZ_APP_POLICY_ALLOW && p.count == 2);
  assert(rz_app_policy_match(&p, "com.example.app"));
  assert(!rz_app_policy_match(&p, "com.example.other"));
  assert(!rz_app_policy_match(&p, NULL));
  rz_app_policy_free(&p);

  const char deny[] = "mode=deny\ncom.example.blocked\n";
  write_config(dirfd, deny, sizeof(deny) - 1);
  assert(rz_app_policy_load(dirfd, &p));
  assert(p.mode == RZ_APP_POLICY_DENY && p.count == 1);
  assert(!rz_app_policy_match(&p, "com.example.blocked"));
  assert(rz_app_policy_match(&p, "com.example.allowed"));
  assert(rz_app_policy_match(&p, NULL));
  rz_app_policy_free(&p);
}

static void test_empty_modes(int dirfd) {
  struct rz_app_policy p;
  const char allow[] = "mode=allow\n";
  write_config(dirfd, allow, sizeof(allow) - 1);
  assert(rz_app_policy_load(dirfd, &p));
  assert(!rz_app_policy_match(&p, "com.example.app"));
  rz_app_policy_free(&p);

  const char deny[] = "mode=deny\n";
  write_config(dirfd, deny, sizeof(deny) - 1);
  assert(rz_app_policy_load(dirfd, &p));
  assert(rz_app_policy_match(&p, "com.example.app"));
  rz_app_policy_free(&p);
}

static void assert_invalid_falls_back(int dirfd, const void *data, size_t size) {
  struct rz_app_policy p;
  write_config(dirfd, data, size);
  assert(!rz_app_policy_load(dirfd, &p));
  assert(p.mode == RZ_APP_POLICY_ALL && p.count == 0 && p.packages == NULL);
  assert(rz_app_policy_match(&p, "com.example.app"));
  rz_app_policy_free(&p);
}

static void test_invalid_syntax(int dirfd) {
  const char no_mode[] = "com.example.app\n";
  assert_invalid_falls_back(dirfd, no_mode, sizeof(no_mode) - 1);
  const char duplicate[] = "mode=allow\nmode=deny\n";
  assert_invalid_falls_back(dirfd, duplicate, sizeof(duplicate) - 1);
  const char bad_name[] = "mode=allow\ncom..example\n";
  assert_invalid_falls_back(dirfd, bad_name, sizeof(bad_name) - 1);
  const char digit_segment[] = "mode=allow\ncom.1example.app\n";
  assert_invalid_falls_back(dirfd, digit_segment, sizeof(digit_segment) - 1);
  const char bad_mode[] = "mode=block\n";
  assert_invalid_falls_back(dirfd, bad_mode, sizeof(bad_mode) - 1);
  const char embedded_nul[] = {'m','o','d','e','=','a','l','l','o','w','\n',
                               'c','o','m','.','x','\0','y'};
  assert_invalid_falls_back(dirfd, embedded_nul, sizeof(embedded_nul));
}

static void test_bounded_file_and_special_files(int dirfd, const char *tmp) {
  struct rz_app_policy p;
  char *large = malloc(16 * 1024 + 1);
  assert(large != NULL);
  memset(large, 'x', 16 * 1024 + 1);
  assert_invalid_falls_back(dirfd, large, 16 * 1024 + 1);
  free(large);

  reset_config(dirfd);
  assert(mkfifoat(dirfd, "rezygisk_apps.conf", 0600) == 0);
  assert(!rz_app_policy_load(dirfd, &p));
  assert(p.mode == RZ_APP_POLICY_ALL);
  unlinkat(dirfd, "rezygisk_apps.conf", 0);

  char target[512];
  snprintf(target, sizeof(target), "%s/target.conf", tmp);
  int fd = open(target, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  assert(fd >= 0);
  assert(write(fd, "mode=allow\ncom.example.app\n", 27) == 27);
  close(fd);
  assert(symlinkat(target, dirfd, "rezygisk_apps.conf") == 0);
  assert(!rz_app_policy_load(dirfd, &p));
  assert(p.mode == RZ_APP_POLICY_ALL);
  unlinkat(dirfd, "rezygisk_apps.conf", 0);
}

int main(void) {
  char tmp[] = "/tmp/rezygisk-app-policy-XXXXXX";
  assert(mkdtemp(tmp) != NULL);
  int dirfd = open(tmp, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  assert(dirfd >= 0);

  test_missing_file_is_allow_all(dirfd);
  test_allow_and_deny_modes(dirfd);
  test_empty_modes(dirfd);
  test_invalid_syntax(dirfd);
  test_bounded_file_and_special_files(dirfd, tmp);

  close(dirfd);
  char target[512];
  snprintf(target, sizeof(target), "%s/target.conf", tmp);
  unlink(target);
  rmdir(tmp);
  puts("app policy host tests: PASS");
  return 0;
}
