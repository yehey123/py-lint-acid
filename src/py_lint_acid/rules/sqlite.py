"""ACID008 SQLite WAL, busy_timeout, and split-connection checks."""

from __future__ import annotations

import ast
from pathlib import Path

from py_lint.models import Finding, Severity


def _imports_sqlite(tree: ast.Module) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import) and any(
            a.name.split(".")[0] in {"sqlite3", "aiosqlite"} for a in node.names
        ):
            return True
        if (
            isinstance(node, ast.ImportFrom)
            and node.module
            and node.module.split(".")[0] in {"sqlite3", "aiosqlite"}
        ):
            return True
    return False


def _check_acid008(path: Path, source: str, tree: ast.Module, severity: Severity) -> list[Finding]:
    if not _imports_sqlite(tree):
        return []
    connects: list[ast.Call] = [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr == "connect"
    ]
    if not connects:
        return []
    findings: list[Finding] = []
    low: str = source.lower()
    if "wal" not in low or "busy_timeout" not in low:
        first: ast.Call = connects[0]
        findings.append(
            Finding(
                rule="ACID008",
                severity=severity,
                path=path,
                line=first.lineno,
                col=first.col_offset,
                message="SQLite `.connect()` used without `WAL` or `busy_timeout` configuration",
            )
        )
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        fn_connects: list[ast.Call] = [
            n
            for n in ast.walk(fn)
            if isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and n.func.attr == "connect"
        ]
        if len(fn_connects) >= 2:
            findings.append(
                Finding(
                    rule="ACID008",
                    severity=severity,
                    path=path,
                    line=fn.lineno,
                    col=fn.col_offset,
                    message=(
                        f"{fn.name}() opens {len(fn_connects)} SQLite connections "
                        "(non-atomic writes)"
                    ),
                )
            )
    return findings
