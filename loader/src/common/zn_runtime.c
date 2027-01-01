#include "zn_runtime.h"

#include <errno.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static bool is_space(char c) {
  return c == ' ' || c == '\t' || c == '\r';
}

static bool has_parent_traversal(const char *path) {
  const char *p = path;
  while (*p != '\0') {
    if (p[0] == '.' && p[1] == '.' && (p[2] == '/' || p[2] == '\0')) {
      if (p == path || p[-1] == '/') return true;
    }
    p++;
  }
  return false;
}

static bool is_valid_lib_path(const char *path, size_t len) {
  if (len == 0 || len >= ZN_LIB_PATH_MAX_LEN) return false;
  if (path[0] == '/') return false;
  if (has_parent_traversal(path)) return false;
  return true;
}

static bool is_valid_target(enum zn_match_type type, const char *target, size_t len) {
  if (len == 0 || len >= ZN_TARGET_MAX_LEN) return false;
  if (type == ZN_MATCH_PATH) return target[0] == '/';
  if (type == ZN_MATCH_NAME) return strchr(target, '/') == NULL;
  return false;
}

static bool parse_line(const char *line, size_t len, struct zn_module_entry *entry) {
  size_t i = 0;
  while (i < len && is_space(line[i])) i++;
  while (len > i && is_space(line[len - 1])) len--;

  if (i == len || line[i] == '#') {
    entry->match_type = ZN_MATCH_NONE;
    return true;
  }

  size_t tok_start = i;
  while (i < len && !is_space(line[i])) i++;
  size_t tok_len = i - tok_start;

  enum zn_match_type type = ZN_MATCH_NONE;
  size_t prefix_len = 0;
  if (tok_len > 5 && memcmp(line + tok_start, "path=", 5) == 0) {
    type = ZN_MATCH_PATH;
    prefix_len = 5;
  } else if (tok_len > 5 && memcmp(line + tok_start, "name=", 5) == 0) {
    type = ZN_MATCH_NAME;
    prefix_len = 5;
  } else {
    return false;
  }

  size_t target_len = tok_len - prefix_len;
  if (target_len >= ZN_TARGET_MAX_LEN) return false;

  while (i < len && is_space(line[i])) i++;
  if (i == len) return false;

  size_t lib_start = i;
  while (i < len && !is_space(line[i])) i++;
  size_t lib_len = i - lib_start;

  /* Reject unexpected extra tokens on the same line. */
  while (i < len && is_space(line[i])) i++;
  if (i != len) return false;

  if (lib_len >= ZN_LIB_PATH_MAX_LEN) return false;

  char target_buf[ZN_TARGET_MAX_LEN];
  char lib_buf[ZN_LIB_PATH_MAX_LEN];
  memcpy(target_buf, line + tok_start + prefix_len, target_len);
  target_buf[target_len] = '\0';
  memcpy(lib_buf, line + lib_start, lib_len);
  lib_buf[lib_len] = '\0';

  if (!is_valid_target(type, target_buf, target_len)) return false;
  if (!is_valid_lib_path(lib_buf, lib_len)) return false;

  entry->match_type = type;
  memcpy(entry->target, target_buf, target_len + 1);
  memcpy(entry->lib_path, lib_buf, lib_len + 1);
  return true;
}

bool zn_parse_modules_buf(const char *buf, size_t len, struct zn_module_list *out) {
  if (out == NULL) return false;
  memset(out, 0, sizeof(*out));

  if (len == 0) return true;
  if (buf == NULL || len > ZN_MODULES_MAX_FILE_SIZE) return false;
  if (memchr(buf, '\0', len) != NULL) return false;

  size_t pos = 0;
  while (pos < len) {
    const char *nl = (const char *)memchr(buf + pos, '\n', len - pos);
    size_t line_len = nl != NULL ? (size_t)(nl - (buf + pos)) : (len - pos);

    struct zn_module_entry entry;
    memset(&entry, 0, sizeof(entry));
    if (!parse_line(buf + pos, line_len, &entry)) {
      memset(out, 0, sizeof(*out));
      return false;
    }

    if (entry.match_type != ZN_MATCH_NONE) {
      if (out->count >= ZN_MODULES_MAX_ENTRIES) {
        memset(out, 0, sizeof(*out));
        return false;
      }
      out->entries[out->count++] = entry;
    }

    pos += line_len + (nl != NULL ? 1U : 0U);
  }

  return true;
}

bool zn_parse_modules_fd(int fd, struct zn_module_list *out) {
  if (out == NULL) return false;
  memset(out, 0, sizeof(*out));
  if (fd < 0) return false;

  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) return false;
  if (st.st_size < 0 || (size_t)st.st_size > ZN_MODULES_MAX_FILE_SIZE) return false;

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

static const char *path_basename(const char *path) {
  const char *slash = strrchr(path, '/');
  return slash != NULL ? slash + 1 : path;
}

bool zn_entry_matches(const struct zn_module_entry *entry,
                      const char *proc_path,
                      const char *proc_name) {
  if (entry == NULL) return false;

  if (entry->match_type == ZN_MATCH_PATH) {
    return proc_path != NULL && strcmp(entry->target, proc_path) == 0;
  }

  if (entry->match_type == ZN_MATCH_NAME) {
    if (proc_name != NULL && proc_name[0] != '\0') {
      return strcmp(entry->target, proc_name) == 0;
    }
    if (proc_path != NULL && proc_path[0] != '\0') {
      return strcmp(entry->target, path_basename(proc_path)) == 0;
    }
  }

  return false;
}

void zn_hyos_init(struct zn_hyos_state *state, bool active,
                  int (*register_fn)(const void *module)) {
  if (state == NULL) return;
  memset(state, 0, sizeof(*state));
  state->active = active;
  state->runtime.type = ZN_RUNTIME_HYOS;
  state->runtime.api_version = ZYGISK_NEXT_HYOS_API_VERSION;
  state->runtime.registerModule = register_fn;
}

void zn_hyos_reset(struct zn_hyos_state *state) {
  if (state == NULL) return;
  state->count = 0;
  memset(state->modules, 0, sizeof(state->modules));
}

int zn_hyos_register_module(struct zn_hyos_state *state, const void *module) {
  if (state == NULL || !state->active || module == NULL) return ZN_FAILED;

  const struct ZygiskNextHyosModule *mod = (const struct ZygiskNextHyosModule *)module;
  if (mod->target_api_version < 1 ||
      mod->target_api_version > ZYGISK_NEXT_HYOS_API_VERSION) {
    return ZN_FAILED;
  }
  if (mod->onAppSpecialized == NULL) return ZN_FAILED;

  for (size_t i = 0; i < state->count; i++) {
    if (state->modules[i].onAppSpecialized == mod->onAppSpecialized) {
      return ZN_SUCCESS;
    }
  }

  if (state->count >= ZN_HYOS_MAX_MODULES) return ZN_FAILED;

  /* Copy module descriptor before returning per HyperOS Runtime API spec. */
  state->modules[state->count++] = *mod;
  return ZN_SUCCESS;
}

const struct ZygiskNextRuntime *zn_hyos_get_runtime(const struct zn_hyos_state *state) {
  if (state == NULL || !state->active || state->runtime.registerModule == NULL) {
    return NULL;
  }
  return &state->runtime;
}

size_t zn_hyos_dispatch_app_specialized(const struct zn_hyos_state *state,
                                        const struct ZnHyosAppSpecializeArgs *args) {
  if (state == NULL || !state->active || args == NULL) return 0;
  if (args->process_name == NULL || args->package_name == NULL || args->se_info == NULL) {
    return 0;
  }

  size_t called = 0;
  for (size_t i = 0; i < state->count; i++) {
    if (state->modules[i].onAppSpecialized != NULL) {
      state->modules[i].onAppSpecialized(args);
      called++;
    }
  }
  return called;
}

static int fallback_plt_hook(void *base_addr, const char *symbol,
                             void *hook_handler, void **original) {
  (void)base_addr;
  (void)symbol;
  (void)hook_handler;
  (void)original;
  return ZN_FAILED;
}

static int fallback_inline_hook(void *target, void *addr, void **original) {
  (void)target;
  (void)addr;
  (void)original;
  return ZN_FAILED;
}

static int fallback_inline_unhook(void *target) {
  (void)target;
  return ZN_FAILED;
}

static struct ZnSymbolResolver *fallback_new_resolver(const char *path, void *base_addr) {
  (void)path;
  (void)base_addr;
  return NULL;
}

static void fallback_free_resolver(struct ZnSymbolResolver *resolver) {
  (void)resolver;
}

static void *fallback_get_base(struct ZnSymbolResolver *resolver) {
  (void)resolver;
  return NULL;
}

static void *fallback_symbol_lookup(struct ZnSymbolResolver *resolver,
                                    const char *name, bool prefix, size_t *size) {
  (void)resolver;
  (void)name;
  (void)prefix;
  (void)size;
  return NULL;
}

static void fallback_for_each_symbols(struct ZnSymbolResolver *resolver,
                                      bool (*callback)(const char *name, void *addr,
                                                       size_t size, void *data),
                                      void *data) {
  (void)resolver;
  (void)callback;
  (void)data;
}

static int fallback_connect_companion(void *handle) {
  (void)handle;
  return -1;
}

static const struct ZygiskNextRuntime *fallback_get_runtime(void) {
  return NULL;
}

void zn_api_init(struct ZygiskNextAPI *api,
                 const struct ZygiskNextAPI *backend) {
  if (api == NULL) return;

  api->pltHook = (backend && backend->pltHook) ? backend->pltHook : fallback_plt_hook;
  api->inlineHook = (backend && backend->inlineHook) ? backend->inlineHook : fallback_inline_hook;
  api->inlineUnhook = (backend && backend->inlineUnhook) ? backend->inlineUnhook : fallback_inline_unhook;
  api->newSymbolResolver = (backend && backend->newSymbolResolver) ? backend->newSymbolResolver : fallback_new_resolver;
  api->freeSymbolResolver = (backend && backend->freeSymbolResolver) ? backend->freeSymbolResolver : fallback_free_resolver;
  api->getBaseAddress = (backend && backend->getBaseAddress) ? backend->getBaseAddress : fallback_get_base;
  api->symbolLookup = (backend && backend->symbolLookup) ? backend->symbolLookup : fallback_symbol_lookup;
  api->forEachSymbols = (backend && backend->forEachSymbols) ? backend->forEachSymbols : fallback_for_each_symbols;
  api->connectCompanion = (backend && backend->connectCompanion) ? backend->connectCompanion : fallback_connect_companion;
  api->getRuntime = (backend && backend->getRuntime) ? backend->getRuntime : fallback_get_runtime;
}
