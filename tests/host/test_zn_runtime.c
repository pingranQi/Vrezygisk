#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "zn_runtime.h"

static int failures;

#define CHECK(expr) do { \
  if (!(expr)) { \
    fprintf(stderr, "FAIL:%d: %s\n", __LINE__, #expr); \
    failures++; \
  } \
} while (0)

static struct zn_hyos_state g_hyos;
static int g_call_order[8];
static size_t g_call_count;
static char g_last_pkg[64];

static int register_adapter(const void *module) {
  return zn_hyos_register_module(&g_hyos, module);
}

static void cb_one(const struct ZnHyosAppSpecializeArgs *args) {
  if (g_call_count < 8) g_call_order[g_call_count++] = 1;
  snprintf(g_last_pkg, sizeof(g_last_pkg), "%s", args->package_name);
}

static void cb_two(const struct ZnHyosAppSpecializeArgs *args) {
  (void)args;
  if (g_call_count < 8) g_call_order[g_call_count++] = 2;
}

static int dummy_plt_hook(void *base_addr, const char *symbol,
                          void *hook_handler, void **original) {
  (void)base_addr;
  (void)symbol;
  (void)hook_handler;
  if (original != NULL) *original = (void *)0x1234;
  return ZN_SUCCESS;
}

static void test_parser(void) {
  struct zn_module_list list;

  /* Empty input succeeds with 0 entries. */
  CHECK(zn_parse_modules_buf("", 0, &list));
  CHECK(list.count == 0);

  /* Valid mixed rules with comments, spaces, tabs, CRLF. */
  const char *sample =
      "# comment\r\n"
      "   \n"
      "path=/system_ext/bin/hyos_spawner lib/arm64-v8a/libhyos.so\r\n"
      "\tname=adbd\tlibadbd.so  \n"
      "path=/apex/com.android.art/bin/artd libartd.so\n";
  CHECK(zn_parse_modules_buf(sample, strlen(sample), &list));
  CHECK(list.count == 3);
  CHECK(list.entries[0].match_type == ZN_MATCH_PATH);
  CHECK(strcmp(list.entries[0].target, "/system_ext/bin/hyos_spawner") == 0);
  CHECK(strcmp(list.entries[0].lib_path, "lib/arm64-v8a/libhyos.so") == 0);
  CHECK(list.entries[1].match_type == ZN_MATCH_NAME);
  CHECK(strcmp(list.entries[1].target, "adbd") == 0);
  CHECK(strcmp(list.entries[1].lib_path, "libadbd.so") == 0);
  CHECK(list.entries[2].match_type == ZN_MATCH_PATH);

  /* Matching semantics. */
  CHECK(zn_entry_matches(&list.entries[0], "/system_ext/bin/hyos_spawner", NULL));
  CHECK(!zn_entry_matches(&list.entries[0], "/system/bin/hyos_spawner", NULL));
  CHECK(zn_entry_matches(&list.entries[1], "/apex/com.android.adbd/bin/adbd", NULL));
  CHECK(zn_entry_matches(&list.entries[1], NULL, "adbd"));
  CHECK(!zn_entry_matches(&list.entries[1], NULL, "adbd2"));

  /* Reject embedded NUL. */
  const char with_nul[] = "name=adbd lib.so\0extra";
  CHECK(!zn_parse_modules_buf(with_nul, sizeof(with_nul) - 1, &list));
  CHECK(list.count == 0);

  /* Reject path traversal and absolute library paths. */
  const char *bad_traversal = "name=adbd ../evil.so\n";
  CHECK(!zn_parse_modules_buf(bad_traversal, strlen(bad_traversal), &list));
  const char *bad_abs_lib = "name=adbd /data/local/tmp/evil.so\n";
  CHECK(!zn_parse_modules_buf(bad_abs_lib, strlen(bad_abs_lib), &list));

  /* Reject relative path= and slash in name=. */
  const char *bad_rel_target = "path=adbd lib.so\n";
  CHECK(!zn_parse_modules_buf(bad_rel_target, strlen(bad_rel_target), &list));
  const char *bad_name_slash = "name=bin/adbd lib.so\n";
  CHECK(!zn_parse_modules_buf(bad_name_slash, strlen(bad_name_slash), &list));

  /* Reject missing lib, extra token, unknown key. */
  const char *bad_missing_lib = "name=adbd\n";
  CHECK(!zn_parse_modules_buf(bad_missing_lib, strlen(bad_missing_lib), &list));
  const char *bad_extra_tok = "name=adbd lib.so extra\n";
  CHECK(!zn_parse_modules_buf(bad_extra_tok, strlen(bad_extra_tok), &list));
  const char *bad_key = "foo=bar lib.so\n";
  CHECK(!zn_parse_modules_buf(bad_key, strlen(bad_key), &list));

  /* Reject oversized file. */
  CHECK(!zn_parse_modules_buf(sample, ZN_MODULES_MAX_FILE_SIZE + 1, &list));

  /* Reject entry count overflow (> ZN_MODULES_MAX_ENTRIES). */
  char overflow_buf[ZN_MODULES_MAX_FILE_SIZE];
  size_t off = 0;
  for (size_t i = 0; i <= ZN_MODULES_MAX_ENTRIES; i++) {
    int n = snprintf(overflow_buf + off, sizeof(overflow_buf) - off,
                     "name=svc%zu lib.so\n", i);
    CHECK(n > 0);
    off += (size_t)n;
  }
  CHECK(!zn_parse_modules_buf(overflow_buf, off, &list));
  CHECK(list.count == 0);

  /* File-descriptor helper on a regular temp file. */
  char tmpl[] = "/tmp/zn_modules_test_XXXXXX";
  int fd = mkstemp(tmpl);
  CHECK(fd >= 0);
  if (fd >= 0) {
    unlink(tmpl);
    size_t slen = strlen(sample);
    CHECK(write(fd, sample, slen) == (ssize_t)slen);
    CHECK(lseek(fd, 0, SEEK_SET) == 0);
    CHECK(zn_parse_modules_fd(fd, &list));
    CHECK(list.count == 3);
    close(fd);
  }
}

static void test_hyos_runtime(void) {
  /* Inactive runtime returns NULL and rejects registration. */
  zn_hyos_init(&g_hyos, false, register_adapter);
  CHECK(zn_hyos_get_runtime(&g_hyos) == NULL);

  struct ZygiskNextHyosModule m1 = {
    .target_api_version = ZYGISK_NEXT_HYOS_API_VERSION,
    .onAppSpecialized = cb_one,
  };
  CHECK(zn_hyos_register_module(&g_hyos, &m1) == ZN_FAILED);

  /* Active runtime exposes ZN_RUNTIME_HYOS v1 and copies descriptors. */
  zn_hyos_init(&g_hyos, true, register_adapter);
  const struct ZygiskNextRuntime *rt = zn_hyos_get_runtime(&g_hyos);
  CHECK(rt != NULL);
  CHECK(rt->type == ZN_RUNTIME_HYOS);
  CHECK(rt->api_version == ZYGISK_NEXT_HYOS_API_VERSION);
  CHECK(rt->registerModule(&m1) == ZN_SUCCESS);

  /* Mutating caller struct after registration must not affect stored copy. */
  m1.onAppSpecialized = NULL;
  m1.target_api_version = 99;

  /* Duplicate callback registration is idempotent. */
  struct ZygiskNextHyosModule m1_dup = {
    .target_api_version = ZYGISK_NEXT_HYOS_API_VERSION,
    .onAppSpecialized = cb_one,
  };
  CHECK(rt->registerModule(&m1_dup) == ZN_SUCCESS);
  CHECK(g_hyos.count == 1);

  /* Reject invalid version or NULL callback. */
  struct ZygiskNextHyosModule bad_ver = {
    .target_api_version = ZYGISK_NEXT_HYOS_API_VERSION + 1,
    .onAppSpecialized = cb_two,
  };
  CHECK(rt->registerModule(&bad_ver) == ZN_FAILED);

  struct ZygiskNextHyosModule bad_cb = {
    .target_api_version = ZYGISK_NEXT_HYOS_API_VERSION,
    .onAppSpecialized = NULL,
  };
  CHECK(rt->registerModule(&bad_cb) == ZN_FAILED);

  struct ZygiskNextHyosModule m2 = {
    .target_api_version = ZYGISK_NEXT_HYOS_API_VERSION,
    .onAppSpecialized = cb_two,
  };
  CHECK(rt->registerModule(&m2) == ZN_SUCCESS);
  CHECK(g_hyos.count == 2);

  /* Reject NULL args or NULL required string fields. */
  struct ZnHyosAppSpecializeArgs bad_args = {
    .process_name = "com.example.app",
    .package_name = NULL,
    .se_info = "default",
  };
  CHECK(zn_hyos_dispatch_app_specialized(&g_hyos, NULL) == 0);
  CHECK(zn_hyos_dispatch_app_specialized(&g_hyos, &bad_args) == 0);

  /* Valid dispatch invokes callbacks in registration order. */
  g_call_count = 0;
  g_last_pkg[0] = '\0';
  struct ZnHyosAppSpecializeArgs args = {
    .process_name = "com.example.app:main",
    .package_name = "com.example.app",
    .se_info = "default:targetSdkVersion=35",
  };
  CHECK(zn_hyos_dispatch_app_specialized(&g_hyos, &args) == 2);
  CHECK(g_call_count == 2);
  CHECK(g_call_order[0] == 1 && g_call_order[1] == 2);
  CHECK(strcmp(g_last_pkg, "com.example.app") == 0);

  zn_hyos_reset(&g_hyos);
  CHECK(g_hyos.count == 0);
}

static void test_api_table(void) {
  struct ZygiskNextAPI api;
  zn_api_init(&api, NULL);

  CHECK(api.pltHook(NULL, "open", NULL, NULL) == ZN_FAILED);
  CHECK(api.inlineHook(NULL, NULL, NULL) == ZN_FAILED);
  CHECK(api.inlineUnhook(NULL) == ZN_FAILED);
  CHECK(api.newSymbolResolver("libc.so", NULL) == NULL);
  CHECK(api.getBaseAddress(NULL) == NULL);
  CHECK(api.symbolLookup(NULL, "open", false, NULL) == NULL);
  CHECK(api.connectCompanion(NULL) == -1);
  CHECK(api.getRuntime() == NULL);

  struct ZygiskNextAPI backend;
  memset(&backend, 0, sizeof(backend));
  backend.pltHook = dummy_plt_hook;
  zn_api_init(&api, &backend);

  void *orig = NULL;
  CHECK(api.pltHook(NULL, "open", NULL, &orig) == ZN_SUCCESS);
  CHECK(orig == (void *)0x1234);
  CHECK(api.inlineHook(NULL, NULL, NULL) == ZN_FAILED);
}

int main(void) {
  test_parser();
  test_hyos_runtime();
  test_api_table();

  if (failures != 0) {
    fprintf(stderr, "%d zn_runtime checks failed\n", failures);
    return 1;
  }
  puts("zn_runtime host tests: PASS");
  return 0;
}
