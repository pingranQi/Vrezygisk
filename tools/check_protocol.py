#!/usr/bin/env python3
"""Check that daemon and loader IPC actions/flags stay byte-for-byte compatible."""

from __future__ import annotations

import re
import sys
from pathlib import Path


def strip_comments(source: str) -> str:
    source = re.sub(r"/\*.*?\*/", " ", source, flags=re.S)
    return re.sub(r"//[^\n]*", "", source)


def enum_body(source: str, name: str) -> str:
    match = re.search(
        rf"\benum\s+{re.escape(name)}\s*(?::\s*[^{{]+)?\s*\{{([^}}]*)\}}",
        strip_comments(source),
        flags=re.S,
    )
    if match is None:
        raise RuntimeError(f"cannot find enum {name}")
    return match.group(1)


def enum_names(source: str, name: str) -> list[str]:
    return [
        item.split("=", 1)[0].strip()
        for item in enum_body(source, name).split(",")
        if item.strip()
    ]


def enum_shift_flags(source: str, name: str) -> dict[str, int]:
    body = enum_body(source, name)
    flags: dict[str, int] = {}
    for item in body.split(","):
        item = item.strip()
        if not item:
            continue
        if not item.startswith("PROCESS_"):
            continue
        match = re.fullmatch(
            r"(PROCESS_[A-Za-z0-9_]+)\s*=\s*\(\s*1u?\s*<<\s*(\d+)\s*\)",
            item,
        )
        if match is None:
            raise RuntimeError(f"unsupported flag definition in {name}: {item}")
        flags[match.group(1)] = int(match.group(2))
    return flags


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    daemon = (root / "zygiskd/src/constants.h").read_text(encoding="utf-8")
    loader = (root / "loader/src/include/daemon.h").read_text(encoding="utf-8")
    module = (root / "loader/src/injector/module.h").read_text(encoding="utf-8")

    daemon_actions = enum_names(daemon, "DaemonSocketAction")
    loader_actions = enum_names(loader, "rezygiskd_actions")
    daemon_flags = enum_shift_flags(daemon, "ProcessFlags")
    loader_flags = enum_shift_flags(module, "rezygiskd_flags")

    failed = False
    if daemon_actions != loader_actions:
        failed = True
        print("IPC action mismatch:")
        for index in range(max(len(daemon_actions), len(loader_actions))):
            left = daemon_actions[index] if index < len(daemon_actions) else "(missing)"
            right = loader_actions[index] if index < len(loader_actions) else "(missing)"
            print(f"  {index}: daemon={left}, loader={right}")

    if daemon_flags != loader_flags:
        failed = True
        print("Process flag mismatch:")
        for name in sorted(set(daemon_flags) | set(loader_flags)):
            left = daemon_flags.get(name, "(missing)")
            right = loader_flags.get(name, "(missing)")
            if left != right:
                print(f"  {name}: daemon={left}, loader={right}")

    if failed:
        return 1

    print(
        f"protocol check passed: {len(daemon_actions)} actions, "
        f"{len(daemon_flags)} process flags"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
