#!/system/bin/sh

set -eu

MODDIR=${0%/*}
if [ "${ZYGISK_ENABLED:-}" ]; then
  exit 0
fi

cd "$MODDIR"

# Magisk may miss module sepolicy.rule loading on some configurations. Reapply
# each statement separately so an unknown device-specific type does not skip
# the remaining valid rules. KernelSU/APatch manage their policy separately.
if [ -z "${KSU:-}" ] && [ -z "${APATCH:-}" ] &&
   command -v magiskpolicy >/dev/null 2>&1 &&
   [ -f "$MODDIR/sepolicy.rule" ]; then
  magiskpolicy_bin=$(command -v magiskpolicy)
  if sepolicy_result=$(sh "$MODDIR/apply-live-sepolicy.sh" \
      "$MODDIR/sepolicy.rule" "$magiskpolicy_bin"); then
    sepolicy_applied=${sepolicy_result%% *}
    sepolicy_failed=${sepolicy_result#* }
    log -p i -t "rezygisk" \
      "Magisk live sepolicy: applied=$sepolicy_applied failed=$sepolicy_failed"
    if [ "$sepolicy_failed" -gt 0 ]; then
      log -p w -t "rezygisk" \
        "Some live SELinux rules were rejected; inspect magiskpolicy/avc logs"
    fi
  else
    log -p w -t "rezygisk" "Live SELinux policy helper failed; continuing boot"
  fi
fi

create_sys_perm() {
  mkdir -p "$1"
  chmod 555 "$1"
  chcon u:object_r:system_file:s0 "$1"
}

export TMP_PATH=/data/adb/rezygisk

# Do not tear down sockets owned by a monitor surviving a KernelSU soft reboot.
# pidof catches the exec'd monitor; TracerPid catches the small pre-exec window.
have_monitor=0
init_tracer="$(awk '/^TracerPid:/{print $2; exit}' /proc/1/status 2>/dev/null || true)"
if [ -n "$init_tracer" ] && [ "$init_tracer" != "0" ]; then
  have_monitor=1
fi
if pidof zygisk-ptrace64 >/dev/null 2>&1; then
  have_monitor=1
fi

if [ "$have_monitor" = "1" ]; then
  log -p i -t "rezygisk" "Monitor already owns init; preserving the active session"
  exit 0
fi

rm -rf "$TMP_PATH"
create_sys_perm "$TMP_PATH" || {
  log -p e -t "rezygisk" "Unable to prepare $TMP_PATH"
  exit 1
}

# Clear status left by the previous boot before the monitor redraws it.
if [ -f "$MODDIR/module.prop.bak" ]; then
  cp "$MODDIR/module.prop.bak" "$MODDIR/module.prop"
fi

CPU_ABIS="$(getprop ro.product.cpu.abilist)"
case ",$CPU_ABIS," in
  *,arm64-v8a,*) ;;
  *) log -p e -t "rezygisk" "arm64-v8a is unavailable; monitor not started"; exit 0 ;;
esac

log -p i -t "rezygisk" "Starting ARM64 ptrace monitor ($*)"
"$MODDIR/bin/zygisk-ptrace64" monitor &

# Start tracing before invoking compatibility scripts; slow modules must not
# delay installation of PTRACE_O_TRACEFORK on init.
if [ -n "$(which magisk 2>/dev/null || true)" ]; then
  for file in ../*; do
    if [ -d "$file" ] && [ -d "$file/zygisk" ] && [ ! -f "$file/disable" ]; then
      if [ -f "$file/post-fs-data.sh" ]; then
        cd "$file"
        log -p i -t "zygisk-sh" "Manually trigger post-fs-data.sh for $file"
        sh "$(realpath ./post-fs-data.sh)" || true
        cd "$MODDIR"
      fi
    fi
  done
fi

exit 0
