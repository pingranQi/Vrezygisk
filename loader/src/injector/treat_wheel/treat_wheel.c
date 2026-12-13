#include <ctype.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "module.h"
#include "treat_wheel.h"
#include "hiding.h"
#include "utils.h"

#define TW_STATE_PATH "/data/adb/treat_wheel/state"
#define TW_LOG_TAG "TreatWheel"

struct treat_wheel_state {
  bool ignoring;
  bool disable_prop_spoofing;
  bool disable_gsi_hiding;
  bool disable_zygote_mountinfo_leak_fixing;
  bool disable_revanced_mounts_umount;
  bool disable_custom_font_loading;
  bool disable_denylist_logic_inversion;
  bool disable_module_loading_traces_hiding;
  bool disable_frida_traces_hiding;
};

static struct treat_wheel_state g_tw_state;
static bool g_tw_state_loaded;

static bool parse_bool_value(const char *value) {
  while (*value && isspace((unsigned char)*value)) value++;
  if (strlen(value) < 4) return false;
  return strncmp(value, "true", 4) == 0 &&
         (value[4] == '\0' || value[4] == '\r' || value[4] == '\n' || isspace((unsigned char)value[4]));
}

static bool load_treat_wheel_state(struct treat_wheel_state *state) {
  memset(state, 0, sizeof(*state));
  FILE *fp = fopen(TW_STATE_PATH, "r");
  if (!fp) {
    PLOGE("Treat Wheel state unavailable");
    return false;
  }

  char line[256];
  while (fgets(line, sizeof(line), fp)) {
    char *equal = strchr(line, '=');
    if (!equal) continue;
    *equal++ = '\0';
    line[strcspn(line, "\r\n")] = '\0';
    bool value = parse_bool_value(equal);

    if (strcmp(line, "ignoring") == 0) state->ignoring = value;
    else if (strcmp(line, "disable_prop_spoofing") == 0) state->disable_prop_spoofing = value;
    else if (strcmp(line, "disable_gsi_hiding") == 0) state->disable_gsi_hiding = value;
    else if (strcmp(line, "disable_zygote_mountinfo_leak_fixing") == 0) state->disable_zygote_mountinfo_leak_fixing = value;
    else if (strcmp(line, "disable_revanced_mounts_umount") == 0) state->disable_revanced_mounts_umount = value;
    else if (strcmp(line, "disable_custom_font_loading") == 0) state->disable_custom_font_loading = value;
    else if (strcmp(line, "disable_denylist_logic_inversion") == 0) state->disable_denylist_logic_inversion = value;
    else if (strcmp(line, "disable_module_loading_traces_hiding") == 0) state->disable_module_loading_traces_hiding = value;
    else if (strcmp(line, "disable_frida_traces_hiding") == 0) state->disable_frida_traces_hiding = value;
  }

  fclose(fp);
  return true;
}

static bool should_hide_extended_traces(uint32_t flags) {
  bool on_denylist = (flags & PROCESS_ON_DENYLIST) != 0;
  return (on_denylist && g_tw_state.disable_denylist_logic_inversion) ||
         (!on_denylist && !g_tw_state.disable_denylist_logic_inversion);
}

void treat_wheel_pre(JNIEnv *env, uint32_t process_flags, const char *process_name) {
  if (!g_tw_state_loaded) {
    g_tw_state_loaded = load_treat_wheel_state(&g_tw_state);
    if (!g_tw_state_loaded) return;
  }
  if (g_tw_state.ignoring) {
    LOGD("Treat Wheel is configured to ignore this process");
    return;
  }

  bool should_hide = should_hide_extended_traces(process_flags);
  if (should_hide) {
    if (!g_tw_state.disable_gsi_hiding && !do_gsi_hiding(env))
      LOGW("GSI marker cleanup failed");

    if (!g_tw_state.disable_zygote_mountinfo_leak_fixing && !do_zygote_mountinfo_leak_hiding(env))
      LOGW("Zygote mount-entry cleanup failed");

    if (!g_tw_state.disable_custom_font_loading && !do_custom_font_loading(env))
      LOGW("Custom font warm-up failed");

    if (!g_tw_state.disable_frida_traces_hiding && !do_frida_hiding(env))
      LOGW("Frida linker cleanup failed");
  }

  if (!g_tw_state.disable_denylist_logic_inversion &&
      !do_denylist_logic_inversion(env, process_flags))
    LOGW("Denylist namespace inversion failed");

  if (should_hide && !g_tw_state.disable_revanced_mounts_umount &&
      !do_revanced_mounts_umount(env, process_name))
    LOGW("ReVanced/Morphe mount cleanup failed");
}

void treat_wheel_post(JNIEnv *env, uint32_t process_flags) {
  if (!g_tw_state_loaded || g_tw_state.ignoring) return;

  if (should_hide_extended_traces(process_flags) &&
      !g_tw_state.disable_module_loading_traces_hiding &&
      !do_atexit_hiding(env))
    LOGW("Atexit registration cleanup unavailable; loader remains resident");
}
