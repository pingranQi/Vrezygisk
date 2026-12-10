#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# /data/adb/modules/rezygisk/loader/tests/run_elf_image_validation_test.sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
LOADER_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
OUT="${TMPDIR:-/tmp}/vrezygisk-elf-image-validation-test"
CC="${CC:-cc}"

"$CC" -std=c18 -Wall -Wextra -Werror \
  -I"$LOADER_DIR/src/include" \
  "$SCRIPT_DIR/elf_image_validation_test.c" \
  -o "$OUT"

BOUNDS_OUT="${TMPDIR:-/tmp}/vrezygisk-elf-file-bounds-test"
"$CC" -std=c18 -Wall -Wextra -Werror \
  -I"$LOADER_DIR/src/include" \
  "$SCRIPT_DIR/elf_file_bounds_test.c" \
  -o "$BOUNDS_OUT"

"$BOUNDS_OUT"
"$OUT"
