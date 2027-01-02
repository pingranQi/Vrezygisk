#!/system/bin/sh
# module/src/apply-live-sepolicy.sh
# Apply each non-comment policy rule independently so one unknown type cannot
# prevent the remaining valid rules from being installed.

set -eu

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <sepolicy.rule> <magiskpolicy>" >&2
  exit 2
fi

RULE_FILE=$1
POLICY_TOOL=$2

if [ ! -f "$RULE_FILE" ]; then
  echo "sepolicy rule file not found: $RULE_FILE" >&2
  exit 2
fi

applied=0
failed=0

while IFS= read -r rule || [ -n "$rule" ]; do
  case "$rule" in
    ''|'#'*) continue ;;
  esac

  if "$POLICY_TOOL" --live "$rule" >/dev/null 2>&1; then
    applied=$((applied + 1))
  else
    failed=$((failed + 1))
  fi
done < "$RULE_FILE"

printf '%s %s\n' "$applied" "$failed"
