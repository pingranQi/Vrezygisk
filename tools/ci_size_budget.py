#!/usr/bin/env python3
"""Enforce conservative compressed ZIP budgets for release/debug module artifacts."""

from __future__ import annotations

import sys
from pathlib import Path

RELEASE_LIMIT = 128 * 1024
DEBUG_LIMIT = 320 * 1024


def main(argv: list[str]) -> int:
    if not argv:
        print("usage: ci_size_budget.py <module-archive.zip> [...]", file=sys.stderr)
        return 2

    failed = False
    seen = {"release": 0, "debug": 0}
    for item in argv:
        path = Path(item)
        if not path.is_file():
            print(f"missing artifact: {path}", file=sys.stderr)
            failed = True
            continue

        if path.name.endswith("-release.zip"):
            kind, limit = "release", RELEASE_LIMIT
        elif path.name.endswith("-debug.zip"):
            kind, limit = "debug", DEBUG_LIMIT
        else:
            print(f"unrecognized artifact flavor: {path.name}", file=sys.stderr)
            failed = True
            continue

        seen[kind] += 1
        size = path.stat().st_size
        print(f"{kind}: {path.name}: {size} bytes / {limit} bytes")
        if size > limit:
            print(f"size budget exceeded: {path.name}", file=sys.stderr)
            failed = True

    for kind, count in seen.items():
        if count == 0:
            print(f"no {kind} archive was checked", file=sys.stderr)
            failed = True

    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
