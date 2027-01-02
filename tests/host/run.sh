#!/bin/sh
# /data/adb/modules/rezygisk/tests/host/run.sh
set -eu

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT HUP INT TERM

CC_BIN=${CC:-cc}
CFLAGS="-D_GNU_SOURCE -std=c11 -O1 -g -Wall -Wextra -Werror -fno-omit-frame-pointer"

build_and_run() {
  name=$1
  shift
  "$CC_BIN" $CFLAGS "$@" -o "$TMP_DIR/$name"
  "$TMP_DIR/$name"
}

# P1: per-module app allow/deny policy parser and bounded file handling.
"$CC_BIN" $CFLAGS -I"$ROOT_DIR/tests/host/stubs" \
  -I"$ROOT_DIR/loader/src/injector" \
  "$ROOT_DIR/loader/src/injector/app_policy.c" \
  "$ROOT_DIR/tests/host/test_app_policy.c" -o "$TMP_DIR/test_app_policy"
"$TMP_DIR/test_app_policy"

# P0: length-prefixed daemon IPC strings reject oversized and truncated frames.
"$CC_BIN" $CFLAGS -I"$ROOT_DIR/tests/host" -I"$ROOT_DIR/loader/src/include" \
  "$ROOT_DIR/loader/src/common/socket_utils.c" \
  "$ROOT_DIR/tests/host/test_socket_utils.c" -o "$TMP_DIR/test_socket_utils"
"$TMP_DIR/test_socket_utils"


# P0: command output is fully drained, bounded, and gated by child exit status.
"$CC_BIN" $CFLAGS -I"$ROOT_DIR/zygiskd/src" \
  "$ROOT_DIR/zygiskd/src/command_exec.c" \
  "$ROOT_DIR/tests/host/test_command_exec.c" -o "$TMP_DIR/test_command_exec"
"$TMP_DIR/test_command_exec"

# P0: Magisk DenyList SQL process names are quoted as SQLite string literals.
"$CC_BIN" $CFLAGS -I"$ROOT_DIR/zygiskd/src" \
  "$ROOT_DIR/tests/host/test_magisk_query.c" -o "$TMP_DIR/test_magisk_query"
"$TMP_DIR/test_magisk_query"

# P1: waitpid retries EINTR and preserves target stop/exit status.
build_and_run test_waitpid_retry "$ROOT_DIR/tests/host/test_waitpid_retry.c"

# P1: Zygote child restores the bionic fdsan level after ReZygisk forks.
build_and_run test_fdsan_compat "$ROOT_DIR/tests/host/test_fdsan_compat.c"

# P1: ptrace tracee tracking survives growth, removal, and reuse.
"$CC_BIN" $CFLAGS "$ROOT_DIR/tests/host/test_tracee_tracker.c" -o "$TMP_DIR/test_tracee_tracker"
"$TMP_DIR/test_tracee_tracker"

# P1: Magisk live SELinux policy applies valid rules even when one rule fails.
sh "$ROOT_DIR/tests/host/test_apply_live_sepolicy.sh"

# P1: monitor state machine and epoll/eventfd lifecycle regression tests.
"$CC_BIN" $CFLAGS "$ROOT_DIR/tests/host/test_monitor_state.c" -o "$TMP_DIR/test_monitor_state"
"$TMP_DIR/test_monitor_state"
"$CC_BIN" $CFLAGS -pthread "$ROOT_DIR/loader/src/ptracer/monitor_event_loop.c" \
  "$ROOT_DIR/tests/host/test_monitor_event_loop.c" -o "$TMP_DIR/test_monitor_event_loop"
"$TMP_DIR/test_monitor_event_loop"

# P1: exact zygote host matching is shared by monitor and regression tests.
"$CC_BIN" $CFLAGS "$ROOT_DIR/tests/host/test_zygote_targets.c" -o "$TMP_DIR/test_zygote_targets"
"$TMP_DIR/test_zygote_targets"

# P0: overflow-safe validation of on-disk ELF byte ranges and tables.
"$CC_BIN" $CFLAGS "$ROOT_DIR/tests/host/test_elf_file_bounds.c" -o "$TMP_DIR/test_elf_file_bounds"
"$TMP_DIR/test_elf_file_bounds"

# P0: bounds-checked ELF hash lookup and malformed ELF64 PLT/GOT parsing.
if "$CC_BIN" $CFLAGS -fsanitize=address,undefined -I"$ROOT_DIR/loader/src/include" \
  "$ROOT_DIR/loader/src/common/vexcore.c" \
  "$ROOT_DIR/tests/host/test_vexcore.c" -o "$TMP_DIR/test_vexcore" 2>/dev/null; then
  ASAN_OPTIONS=detect_leaks=1 "$TMP_DIR/test_vexcore"
else
  echo "ASan/UBSan unavailable for ELF/GOT tests; using strict build" >&2
  build_and_run test_vexcore -I"$ROOT_DIR/loader/src/include" \
    "$ROOT_DIR/loader/src/common/vexcore.c" \
    "$ROOT_DIR/tests/host/test_vexcore.c"
fi

# P0: parser fixtures for mountinfo tokenization and escaped paths.
"$CC_BIN" $CFLAGS -I"$ROOT_DIR/zygiskd/src" \
  "$ROOT_DIR/tests/host/test_mountinfo_parser.c" -o "$TMP_DIR/test_mountinfo_parser"
"$TMP_DIR/test_mountinfo_parser"

if "$CC_BIN" $CFLAGS -fsanitize=address,undefined \
  "$ROOT_DIR/loader/src/injector/alloc.c" \
  "$ROOT_DIR/tests/host/test_alloc.c" \
  -o "$TMP_DIR/test_alloc" 2>/dev/null; then
  ASAN_OPTIONS=detect_leaks=1 "$TMP_DIR/test_alloc"
else
  echo "ASan/UBSan unavailable; retrying strict non-sanitized host tests" >&2
  build_and_run test_alloc "$ROOT_DIR/loader/src/injector/alloc.c" \
    "$ROOT_DIR/tests/host/test_alloc.c"
fi

if "$CC_BIN" $CFLAGS -fsanitize=address,undefined \
  "$ROOT_DIR/tests/host/test_memory_range.c" \
  -o "$TMP_DIR/test_memory_range" 2>/dev/null; then
  ASAN_OPTIONS=detect_leaks=1 "$TMP_DIR/test_memory_range"
else
  echo "ASan/UBSan unavailable for memory-range tests; using strict build" >&2
  build_and_run test_memory_range "$ROOT_DIR/tests/host/test_memory_range.c"
fi

if "$CC_BIN" $CFLAGS -fsanitize=address,undefined -pthread \
  "$ROOT_DIR/tests/host/test_resource_lifecycle.c" \
  -o "$TMP_DIR/test_resource_lifecycle" 2>/dev/null; then
  ASAN_OPTIONS=detect_leaks=1 "$TMP_DIR/test_resource_lifecycle"
else
  echo "ASan/UBSan unavailable for resource lifecycle tests; using strict build" >&2
  "$CC_BIN" $CFLAGS -pthread \
    "$ROOT_DIR/tests/host/test_resource_lifecycle.c" \
    -o "$TMP_DIR/test_resource_lifecycle"
  "$TMP_DIR/test_resource_lifecycle"
fi

# P1: ZN API v4, zn_modules.txt parser, and HyperOS Runtime v1 registry.
if "$CC_BIN" $CFLAGS -fsanitize=address,undefined -I"$ROOT_DIR/loader/src/include" \
  "$ROOT_DIR/loader/src/common/zn_runtime.c" \
  "$ROOT_DIR/tests/host/test_zn_runtime.c" -o "$TMP_DIR/test_zn_runtime" 2>/dev/null; then
  ASAN_OPTIONS=detect_leaks=1 "$TMP_DIR/test_zn_runtime"
else
  echo "ASan/UBSan unavailable for zn_runtime tests; using strict build" >&2
  build_and_run test_zn_runtime -I"$ROOT_DIR/loader/src/include" \
    "$ROOT_DIR/loader/src/common/zn_runtime.c" \
    "$ROOT_DIR/tests/host/test_zn_runtime.c"
fi
