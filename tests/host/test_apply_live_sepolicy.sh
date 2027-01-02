#!/bin/sh
# tests/host/test_apply_live_sepolicy.sh
set -eu

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT HUP INT TERM

RULES="$TMP_DIR/sepolicy.rule"
TOOL="$TMP_DIR/magiskpolicy"
CAPTURE="$TMP_DIR/applied-rules"

cat > "$RULES" <<'EOF'
# comment must be skipped
allow zygote adb_data_file dir search

allow zygote adb_data_file file read
allow unknown_type zygote file open
EOF
# Exercise the POSIX while-read final-line case without a trailing newline.
printf '%s' 'allow zygote proc file read' >> "$RULES"

cat > "$TOOL" <<'EOF'
#!/bin/sh
[ "$#" -eq 2 ] || exit 90
[ "$1" = "--live" ] || exit 91
printf '%s\n' "$2" >> "$SEPOLICY_CAPTURE"
case "$2" in
  *unknown_type*) exit 1 ;;
esac
exit 0
EOF
chmod 0755 "$TOOL"

export SEPOLICY_CAPTURE="$CAPTURE"
RESULT=$(sh "$ROOT_DIR/module/src/apply-live-sepolicy.sh" "$RULES" "$TOOL")
[ "$RESULT" = "3 1" ]
[ "$(wc -l < "$CAPTURE" | tr -d ' ')" = "4" ]

EXPECTED="$TMP_DIR/expected"
cat > "$EXPECTED" <<'EOF'
allow zygote adb_data_file dir search
allow zygote adb_data_file file read
allow unknown_type zygote file open
allow zygote proc file read
EOF
cmp "$EXPECTED" "$CAPTURE"

if sh "$ROOT_DIR/module/src/apply-live-sepolicy.sh" "$TMP_DIR/missing.rule" "$TOOL" >/dev/null 2>&1; then
  echo "missing rule file must fail" >&2
  exit 1
fi

echo "live sepolicy helper tests: PASS"
