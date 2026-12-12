#!/usr/bin/env python3
"""Validate daemon/loader IPC enum names and numeric values."""

from __future__ import annotations

import ast
import operator
import re
from pathlib import Path

_BINARY = {
    ast.LShift: operator.lshift,
    ast.RShift: operator.rshift,
    ast.BitOr: operator.or_,
    ast.BitAnd: operator.and_,
}
_UNARY = {ast.UAdd: operator.pos, ast.USub: operator.neg, ast.Invert: operator.invert}


def strip_comments(source: str) -> str:
    source = re.sub(r"/\*.*?\*/", " ", source, flags=re.S)
    return re.sub(r"//[^\n]*", "", source)


def eval_integer(expr: str, symbols: dict[str, int]) -> int:
    """Evaluate only integer literals and a small, explicit C constant subset."""
    expr = re.sub(r"(?<=\d)[uUlL]+\b", "", expr.strip())
    node = ast.parse(expr, mode="eval").body

    def visit(item: ast.AST) -> int:
        if isinstance(item, ast.Constant) and isinstance(item.value, int):
            return item.value
        if isinstance(item, ast.Name) and item.id in symbols:
            return symbols[item.id]
        if isinstance(item, ast.BinOp) and type(item.op) in _BINARY:
            return _BINARY[type(item.op)](visit(item.left), visit(item.right))
        if isinstance(item, ast.UnaryOp) and type(item.op) in _UNARY:
            return _UNARY[type(item.op)](visit(item.operand))
        raise ValueError(f"unsupported integer expression: {expr}")

    return visit(node)


def enum_values(source: str, name: str) -> dict[str, int]:
    clean = strip_comments(source)
    match = re.search(
        rf"\benum\s+{re.escape(name)}\s*(?::\s*[^{{]+)?\s*\{{([^}}]*)\}}",
        clean,
        flags=re.S,
    )
    if match is None:
        raise RuntimeError(f"cannot find enum {name}")

    values: dict[str, int] = {}
    next_value = 0
    for raw_item in match.group(1).split(","):
        item = raw_item.strip()
        if not item:
            continue
        parts = item.split("=", 1)
        enum_name = parts[0].strip()
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", enum_name):
            raise RuntimeError(f"invalid enumerator in {name}: {enum_name}")
        value = eval_integer(parts[1], values) if len(parts) == 2 else next_value
        values[enum_name] = value
        next_value = value + 1
    return values


def compare(label: str, left: dict[str, int], right: dict[str, int]) -> bool:
    if left == right:
        return True
    print(f"{label} mismatch:")
    for name in sorted(set(left) | set(right)):
        a = left.get(name, "(missing)")
        b = right.get(name, "(missing)")
        if a != b:
            print(f"  {name}: daemon={a}, loader={b}")
    return False


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    daemon = (root / "zygiskd/src/constants.h").read_text(encoding="utf-8")
    loader = (root / "loader/src/include/daemon.h").read_text(encoding="utf-8")
    module = (root / "loader/src/injector/module.h").read_text(encoding="utf-8")
    loader_socket = (root / "loader/src/common/socket_utils.c").read_text(encoding="utf-8")
    daemon_utils = (root / "zygiskd/src/utils.c").read_text(encoding="utf-8")
    daemon_main = (root / "zygiskd/src/zygiskd.c").read_text(encoding="utf-8")

    checks = (
        ("IPC actions", enum_values(daemon, "DaemonSocketAction"),
         enum_values(loader, "rezygiskd_actions")),
        ("Process flags",
         {k: v for k, v in enum_values(daemon, "ProcessFlags").items() if k.startswith("PROCESS_")},
         {k: v for k, v in enum_values(module, "rezygiskd_flags").items() if k.startswith("PROCESS_")}),
        ("Mount namespace states", enum_values(daemon, "MountNamespaceState"),
         enum_values(loader, "mount_namespace_state")),
    )
    abi_checks = (
        ("loader LP64 size_t assertion", "#if SIZE_MAX != UINT64_MAX" in loader_socket),
        ("daemon LP64 size_t assertion", "#if SIZE_MAX != UINT64_MAX" in daemon_utils),
        ("controller header wire layout", "rzd_msg_header_wire_layout" in daemon_main),
        ("controller info wire layout", "rzd_info_payload_wire_layout" in daemon_main),
    )
    for label, ok in abi_checks:
        if not ok:
            print(f"{label} missing")

    passed = all(compare(*check) for check in checks) and all(ok for _, ok in abi_checks)
    if not passed:
        return 1

    print(
        f"protocol check passed: {len(checks[0][1])} actions, "
        f"{len(checks[1][1])} process flags, "
        f"{len(checks[2][1])} mount namespace states"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
