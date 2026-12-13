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

# P0: daemon SOCK_STREAM helpers complete partial transfers and reject truncated reads.
"$CC_BIN" $CFLAGS -pthread "$ROOT_DIR/tests/host/test_stream_io.c" -o "$TMP_DIR/test_stream_io"
"$TMP_DIR/test_stream_io"

# P0: length-prefixed daemon IPC strings reject oversized and truncated frames.
"$CC_BIN" $CFLAGS -I"$ROOT_DIR/tests/host" -I"$ROOT_DIR/loader/src/include" \
  "$ROOT_DIR/loader/src/common/socket_utils.c" \
  "$ROOT_DIR/tests/host/test_socket_utils.c" -o "$TMP_DIR/test_socket_utils"
"$TMP_DIR/test_socket_utils"

# P1: monitor state machine and epoll/eventfd lifecycle regression tests.
"$CC_BIN" $CFLAGS "$ROOT_DIR/tests/host/test_monitor_state.c" -o "$TMP_DIR/test_monitor_state"
"$TMP_DIR/test_monitor_state"
"$CC_BIN" $CFLAGS -pthread "$ROOT_DIR/loader/src/ptracer/monitor_event_loop.c" \
  "$ROOT_DIR/tests/host/test_monitor_event_loop.c" -o "$TMP_DIR/test_monitor_event_loop"
"$TMP_DIR/test_monitor_event_loop"

# P1: pidfd signaling remains bound to the captured process identity.
"$CC_BIN" $CFLAGS "$ROOT_DIR/tests/host/test_pidfd_utils.c" -o "$TMP_DIR/test_pidfd_utils"
"$TMP_DIR/test_pidfd_utils"

# P1: /proc/<pid>/stat parser handles ')' and embedded newlines in comm.
"$CC_BIN" $CFLAGS "$ROOT_DIR/tests/host/test_proc_stat.c" -o "$TMP_DIR/test_proc_stat"
"$TMP_DIR/test_proc_stat"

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
