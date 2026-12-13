#!/system/bin/sh

set -eu

MODDIR=${0%/*}
if [ "${ZYGISK_ENABLED:-}" ]; then
  exit 0
fi

cd "$MODDIR"

# Preserve Treat Wheel settings across module updates.
TW_CONFIG_DIR=/data/adb/treat_wheel
mkdir -p "$TW_CONFIG_DIR"
if [ ! -f "$TW_CONFIG_DIR/state" ] && [ -f "$MODDIR/treat_wheel/state" ]; then
  cp "$MODDIR/treat_wheel/state" "$TW_CONFIG_DIR/state"
fi
chmod 600 "$TW_CONFIG_DIR/state" 2>/dev/null || true


# Magisk compatibility: trigger classic Zygisk module lifecycle scripts.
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

create_sys_perm() {
  mkdir -p "$1"
  chmod 555 "$1"
  chcon u:object_r:system_file:s0 "$1"
}

export TMP_PATH=/data/adb/rezygisk

# Serialize post-fs-data and KernelSU late-load bootstrap paths.
# The boot ID makes a lock left by a previous boot safely reclaimable.
LOCKDIR=/data/adb/rezygisk-init.lock
BOOT_ID="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || true)"
if [ -z "$BOOT_ID" ]; then
  log -p e -t "rezygisk" "Unable to read boot ID; refusing an unlocked monitor start"
  exit 1
fi

if ! mkdir "$LOCKDIR" 2>/dev/null; then
  LOCK_BOOT_ID="$(cat "$LOCKDIR/boot_id" 2>/dev/null || true)"
  LOCK_PID="$(cat "$LOCKDIR/pid" 2>/dev/null || true)"

  if [ "$LOCK_BOOT_ID" = "$BOOT_ID" ] &&
      [ -n "$LOCK_PID" ] &&
      case "$LOCK_PID" in *[!0-9]*) false ;; *) true ;; esac &&
      kill -0 "$LOCK_PID" 2>/dev/null; then
    log -p i -t "rezygisk" "Another bootstrap process is active; skipping duplicate start"
    exit 0
  fi

  # Give a concurrent creator time to publish owner metadata. If it remains
  # incomplete after the grace period, treat it as a stale interrupted start.
  if [ -z "$LOCK_BOOT_ID" ] || [ "$LOCK_BOOT_ID" = "$BOOT_ID" ] && [ -z "$LOCK_PID" ]; then
    sleep 1
    LOCK_BOOT_ID="$(cat "$LOCKDIR/boot_id" 2>/dev/null || true)"
    LOCK_PID="$(cat "$LOCKDIR/pid" 2>/dev/null || true)"

    if [ "$LOCK_BOOT_ID" = "$BOOT_ID" ] &&
        [ -n "$LOCK_PID" ] &&
        case "$LOCK_PID" in *[!0-9]*) false ;; *) true ;; esac &&
        kill -0 "$LOCK_PID" 2>/dev/null; then
      log -p i -t "rezygisk" "Another bootstrap process is active; skipping duplicate start"
      exit 0
    fi
  fi

  rm -rf "$LOCKDIR"
  if ! mkdir "$LOCKDIR" 2>/dev/null; then
    log -p i -t "rezygisk" "Another bootstrap won the lock race; skipping duplicate start"
    exit 0
  fi
fi

printf '%s\n' "$BOOT_ID" > "$LOCKDIR/boot_id"
printf '%s\n' "$$" > "$LOCKDIR/pid"
trap 'rm -f "$LOCKDIR/boot_id" "$LOCKDIR/pid"; rmdir "$LOCKDIR" 2>/dev/null || true' EXIT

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
exit 0
