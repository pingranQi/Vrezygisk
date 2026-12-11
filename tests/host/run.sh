#!/bin/sh
# /data/adb/modules/rezygisk/tests/host/run.sh
set -eu

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT HUP INT TERM

CC_BIN=${CC:-cc}
CFLAGS="-D_GNU_SOURCE -std=c11 -O1 -g -Wall -Wextra -Werror -fno-omit-frame-pointer"

# P0: bounds-checked ELF hash lookup and ELF64 PLT/GOT relocation parsing.
"$CC_BIN" $CFLAGS -I"$ROOT_DIR/loader/src/include" \
  "$ROOT_DIR/loader/src/common/vexcore.c" \
  "$ROOT_DIR/tests/host/test_vexcore.c" -o "$TMP_DIR/test_vexcore"
"$TMP_DIR/test_vexcore"

# P0: exact stream framing under short reads/writes and peer EOF.
"$CC_BIN" $CFLAGS "$ROOT_DIR/tests/host/test_io_full.c" -o "$TMP_DIR/test_io_full"

# P0: SCM_RIGHTS transfer validates ancillary data and sets close-on-exec.
"$CC_BIN" $CFLAGS "$ROOT_DIR/tests/host/test_fd_transfer.c" -o "$TMP_DIR/test_fd_transfer"
"$TMP_DIR/test_fd_transfer"
"$TMP_DIR/test_io_full"

# P0: parser fixtures for mountinfo tokenization and escaped paths.
"$CC_BIN" $CFLAGS -I"$ROOT_DIR/zygiskd/src" \
  "$ROOT_DIR/tests/host/test_mountinfo_parser.c" -o "$TMP_DIR/test_mountinfo_parser"
"$TMP_DIR/test_mountinfo_parser"

build_and_run() {
  name=$1
  shift
  "$CC_BIN" $CFLAGS "$@" -o "$TMP_DIR/$name"
  "$TMP_DIR/$name"
}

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
