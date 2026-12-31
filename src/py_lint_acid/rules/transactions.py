"""ACID001, ACID002, ACID003, ACID004, and ACID005 transaction and query checks."""

from __future__ import annotations

import ast
from pathlib import Path

from py_lint.models import Finding, Severity

from py_lint_acid.rules.constants import (
    _DB_MUTATION_ATTRS,
    _EXT_IO_PREFIXES,
    _ROUNDTRIP_ATTRS,
    _SEND_IO_KEYWORDS,
    _TOCTOU_ATTRS,
)
from py_lint_acid.rules.helpers import _dotted_name, _is_db_receiver


def _is_db_mutation_call(call: ast.Call) -> bool:
    if not isinstance(call.func, ast.Attribute):
        return False
    if call.func.attr == "with_for_update":
        return True
    return call.func.attr in _DB_MUTATION_ATTRS and _is_db_receiver(call.func.value)


def _is_external_io_call(call: ast.Call) -> bool:
    name: str | None = _dotted_name(call.func)
    if name is None:
        return False
    if name.startswith(_EXT_IO_PREFIXES):
        return True
    leaf: str = name.split(".")[-1]
    return leaf.startswith("send_") and any(k in leaf for k in _SEND_IO_KEYWORDS)


def _is_update_chain(cur: ast.AST) -> bool:
    while isinstance(cur, ast.Call):
        if isinstance(cur.func, ast.Name) and cur.func.id == "update":
            return True
        if not isinstance(cur.func, ast.Attribute):
            return False
        if cur.func.attr == "update":
            return True
        cur = cur.func.value
    return False


def _has_atomic_update_where(calls: list[ast.Call]) -> bool:
    return any(
        isinstance(call.func, ast.Attribute)
        and call.func.attr == "where"
        and _is_update_chain(call.func.value)
        for call in calls
    )


def _is_toctou_function(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    calls: list[ast.Call],
) -> bool:
    has_lock: bool = any(
        isinstance(c.func, ast.Attribute) and c.func.attr == "with_for_update" for c in calls
    )
    if has_lock or _has_atomic_update_where(calls):
        return False
    has_read: bool = any(
        (isinstance(c.func, ast.Name) and c.func.id == "select")
        or (
            isinstance(c.func, ast.Attribute)
            and c.func.attr == "get"
            and _is_db_receiver(c.func.value)
        )
        for c in calls
    )
    if not has_read:
        return False
    for node in ast.walk(fn):
        if isinstance(node, ast.If) and any(
            isinstance(sub, ast.Attribute) and sub.attr in _TOCTOU_ATTRS
            for sub in ast.walk(node.test)
        ):
            return True
    return False


def _check_fn_transactions(
    path: Path,
    tree: ast.Module,
    sev_001: Severity | None,
    sev_003: Severity | None,
    sev_004: Severity | None,
) -> list[Finding]:
    findings: list[Finding] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        calls: list[ast.Call] = [n for n in ast.walk(node) if isinstance(n, ast.Call)]
        commits: list[ast.Call] = [
            c for c in calls if isinstance(c.func, ast.Attribute) and c.func.attr == "commit"
        ]
        if sev_001 is not None and len(commits) >= 2:
            findings.append(
                Finding(
                    rule="ACID001",
                    severity=sev_001,
                    path=path,
                    line=node.lineno,
                    col=node.col_offset,
                    message=(
                        f"{node.name}() has {len(commits)} `.commit()` calls; "
                        "keep one atomic transaction"
                    ),
                )
            )
        if (
            sev_003 is not None
            and any(_is_db_mutation_call(c) for c in calls)
            and any(_is_external_io_call(c) for c in calls)
        ):
            findings.append(
                Finding(
                    rule="ACID003",
                    severity=sev_003,
                    path=path,
                    line=node.lineno,
                    col=node.col_offset,
                    message=f"{node.name}() mixes DB mutation with external I/O",
                )
            )
        if sev_004 is not None and commits and _is_toctou_function(node, calls):
            findings.append(
                Finding(
                    rule="ACID004",
                    severity=sev_004,
                    path=path,
                    line=node.lineno,
                    col=node.col_offset,
                    message=(
                        f"{node.name}() has read-check-modify without `with_for_update()` "
                        "or atomic `update().where()`"
                    ),
                )
            )
    return findings


def _check_acid002(path: Path, tree: ast.Module, severity: Severity) -> list[Finding]:
    return [
        Finding(
            rule="ACID002",
            severity=severity,
            path=path,
            line=node.lineno,
            col=node.col_offset,
            message="Service should use `begin_nested()` savepoints instead of `.rollback()`",
        )
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "rollback"
    ]


def _check_acid005(path: Path, tree: ast.Module, severity: Severity) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[int] = set()
    for node in ast.walk(tree):
        if not isinstance(node, (ast.For, ast.AsyncFor)):
            continue
        for child in ast.walk(node):
            if (
                isinstance(child, ast.Call)
                and isinstance(child.func, ast.Attribute)
                and child.func.attr in _ROUNDTRIP_ATTRS
                and _is_db_receiver(child.func.value)
                and child.lineno not in seen
            ):
                seen.add(child.lineno)
                findings.append(
                    Finding(
                        rule="ACID005",
                        severity=severity,
                        path=path,
                        line=child.lineno,
                        col=child.col_offset,
                        message="DB round-trip inside loop (potential N+1 query)",
                    )
                )
    return findings
