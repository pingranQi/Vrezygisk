#include "zn_runtime.h"

#include <errno.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static bool is_sp(char c) { return c == ' ' || c == '\t' || c == '\r'; }

static bool is_safe_rel_path(const char *p, size_t len) {
  if (len == 0 || len >= ZN_LIB_PATH_MAX_LEN || p[0] == '/') return false;
  for (const char *s = p; *s; s++) {
    if (s[0] == '.' && s[1] == '.' && (s[2] == '/' || s[2] == '\0') &&
        (s == p || s[-1] == '/')) {
      return false;
    }
  }
  return true;
}

static bool parse_line(const char *s, size_t len, struct zn_module_entry *e) {
  size_t i = 0;
  while (i < len && is_sp(s[i])) i++;
  while (len > i && is_sp(s[len - 1])) len--;
  if (i == len || s[i] == '#') {
    e->match_type = ZN_MATCH_NONE;
    return true;
  }

  size_t t0 = i;
  while (i < len && !is_sp(s[i])) i++;
  size_t tlen = i - t0;
  enum zn_match_type type = ZN_MATCH_NONE;
  if (tlen > 5 && memcmp(s + t0, "path=", 5) == 0) type = ZN_MATCH_PATH;
  else if (tlen > 5 && memcmp(s + t0, "name=", 5) == 0) type = ZN_MATCH_NAME;
  else return false;

  tlen -= 5;
  while (i < len && is_sp(s[i])) i++;
  size_t l0 = i;
  while (i < len && !is_sp(s[i])) i++;
  size_t llen = i - l0;
  while (i < len && is_sp(s[i])) i++;
  if (i != len || tlen == 0 || tlen >= ZN_TARGET_MAX_LEN || llen == 0 || llen >= ZN_LIB_PATH_MAX_LEN) {
    return false;
  }

  memcpy(e->target, s + t0 + 5, tlen);
  e->target[tlen] = '\0';
  if ((type == ZN_MATCH_PATH && e->target[0] != '/') ||
      (type == ZN_MATCH_NAME && strchr(e->target, '/') != NULL)) {
    return false;
  }

  memcpy(e->lib_path, s + l0, llen);
  e->lib_path[llen] = '\0';
  if (!is_safe_rel_path(e->lib_path, llen)) return false;

  e->match_type = type;
  return true;
}

bool zn_parse_modules_buf(const char *buf, size_t len, struct zn_module_list *out) {
  if (!out) return false;
  memset(out, 0, sizeof(*out));
  if (len == 0) return true;
  if (!buf || len > ZN_MODULES_MAX_FILE_SIZE || memchr(buf, '\0', len)) return false;

  for (size_t pos = 0; pos < len;) {
    const char *nl = (const char *)memchr(buf + pos, '\n', len - pos);
    size_t line_len = nl ? (size_t)(nl - (buf + pos)) : (len - pos);
    struct zn_module_entry e;
    memset(&e, 0, sizeof(e));
    if (!parse_line(buf + pos, line_len, &e) ||
        (e.match_type != ZN_MATCH_NONE && out->count >= ZN_MODULES_MAX_ENTRIES)) {
      memset(out, 0, sizeof(*out));
      return false;
    }
    if (e.match_type != ZN_MATCH_NONE) out->entries[out->count++] = e;
    pos += line_len + (nl ? 1U : 0U);
  }
  return true;
}

bool zn_parse_modules_fd(int fd, struct zn_module_list *out) {
  if (!out) return false;
  memset(out, 0, sizeof(*out));
  if (fd < 0) return false;

  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
      (size_t)st.st_size > ZN_MODULES_MAX_FILE_SIZE) {
    return false;
  }
  size_t expected = (size_t)st.st_size;
  if (expected == 0) return true;

  char buf[ZN_MODULES_MAX_FILE_SIZE];
  size_t total = 0;
  while (total < expected) {
    ssize_t n = read(fd, buf + total, expected - total);
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (n == 0) break;
    total += (size_t)n;
  }
  return zn_parse_modules_buf(buf, total, out);
}

bool zn_entry_matches(const struct zn_module_entry *e,
                      const char *proc_path, const char *proc_name) {
  if (!e) return false;
  if (e->match_type == ZN_MATCH_PATH) {
    return proc_path != NULL && strcmp(e->target, proc_path) == 0;
  }
  if (e->match_type == ZN_MATCH_NAME) {
    if (proc_name && proc_name[0]) return strcmp(e->target, proc_name) == 0;
    if (proc_path && proc_path[0]) {
      const char *slash = strrchr(proc_path, '/');
      return strcmp(e->target, slash ? slash + 1 : proc_path) == 0;
    }
  }
  return false;
}

void zn_hyos_init(struct zn_hyos_state *st, bool active, int (*reg_fn)(const void *)) {
  if (!st) return;
  memset(st, 0, sizeof(*st));
  st->active = active;
  st->runtime.type = ZN_RUNTIME_HYOS;
  st->runtime.api_version = ZYGISK_NEXT_HYOS_API_VERSION;
  st->runtime.registerModule = reg_fn;
}

void zn_hyos_reset(struct zn_hyos_state *st) {
  if (!st) return;
  st->count = 0;
  memset(st->modules, 0, sizeof(st->modules));
}

int zn_hyos_register_module(struct zn_hyos_state *st, const void *module) {
  const struct ZygiskNextHyosModule *m = (const struct ZygiskNextHyosModule *)module;
  if (!st || !st->active || !m || !m->onAppSpecialized ||
      m->target_api_version < 1 || m->target_api_version > ZYGISK_NEXT_HYOS_API_VERSION) {
    return ZN_FAILED;
  }
  for (size_t i = 0; i < st->count; i++) {
    if (st->modules[i].onAppSpecialized == m->onAppSpecialized) return ZN_SUCCESS;
  }
  if (st->count >= ZN_HYOS_MAX_MODULES) return ZN_FAILED;
  st->modules[st->count++] = *m;
  return ZN_SUCCESS;
}

const struct ZygiskNextRuntime *zn_hyos_get_runtime(const struct zn_hyos_state *st) {
  return (st && st->active && st->runtime.registerModule) ? &st->runtime : NULL;
}

size_t zn_hyos_dispatch_app_specialized(const struct zn_hyos_state *st,
                                        const struct ZnHyosAppSpecializeArgs *args) {
  if (!st || !st->active || !args || !args->process_name || !args->package_name || !args->se_info) {
    return 0;
  }
  size_t called = 0;
  for (size_t i = 0; i < st->count; i++) {
    if (st->modules[i].onAppSpecialized) {
      st->modules[i].onAppSpecialized(args);
      called++;
    }
  }
  return called;
}

static int fb_plt(void *a, const char *b, void *c, void **d) { (void)a;(void)b;(void)c;(void)d; return ZN_FAILED; }
static int fb_ih(void *a, void *b, void **c) { (void)a;(void)b;(void)c; return ZN_FAILED; }
static int fb_iu(void *a) { (void)a; return ZN_FAILED; }
static struct ZnSymbolResolver *fb_nr(const char *a, void *b) { (void)a;(void)b; return NULL; }
static void fb_fr(struct ZnSymbolResolver *a) { (void)a; }
static void *fb_gb(struct ZnSymbolResolver *a) { (void)a; return NULL; }
static void *fb_sl(struct ZnSymbolResolver *a, const char *b, bool c, size_t *d) { (void)a;(void)b;(void)c;(void)d; return NULL; }
static void fb_fe(struct ZnSymbolResolver *a, bool (*b)(const char *, void *, size_t, void *), void *c) { (void)a;(void)b;(void)c; }
static int fb_cc(void *a) { (void)a; return -1; }
static const struct ZygiskNextRuntime *fb_gr(void) { return NULL; }

void zn_api_init(struct ZygiskNextAPI *api, const struct ZygiskNextAPI *b) {
  if (!api) return;
  api->pltHook = (b && b->pltHook) ? b->pltHook : fb_plt;
  api->inlineHook = (b && b->inlineHook) ? b->inlineHook : fb_ih;
  api->inlineUnhook = (b && b->inlineUnhook) ? b->inlineUnhook : fb_iu;
  api->newSymbolResolver = (b && b->newSymbolResolver) ? b->newSymbolResolver : fb_nr;
  api->freeSymbolResolver = (b && b->freeSymbolResolver) ? b->freeSymbolResolver : fb_fr;
  api->getBaseAddress = (b && b->getBaseAddress) ? b->getBaseAddress : fb_gb;
  api->symbolLookup = (b && b->symbolLookup) ? b->symbolLookup : fb_sl;
  api->forEachSymbols = (b && b->forEachSymbols) ? b->forEachSymbols : fb_fe;
  api->connectCompanion = (b && b->connectCompanion) ? b->connectCompanion : fb_cc;
  api->getRuntime = (b && b->getRuntime) ? b->getRuntime : fb_gr;
}
