"""SOLID002 fat-route and SOLID003 model-coupling checks."""

from __future__ import annotations

import ast
from pathlib import Path

from py_lint.config import Config
from py_lint.models import Finding, Severity

from py_lint_acid.rules.constants import _DIRECT_DB_FUNCS, _DIRECT_DB_METHODS
from py_lint_acid.rules.helpers import _dotted_name, _is_db_receiver


def _check_solid002(
    path: Path, tree: ast.Module, config: Config, severity: Severity
) -> list[Finding]:
    count: int = 0
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        is_db_func: bool = isinstance(node.func, ast.Name) and node.func.id in _DIRECT_DB_FUNCS
        is_db_method: bool = (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in _DIRECT_DB_METHODS
            and _is_db_receiver(node.func.value)
        )
        if is_db_func or is_db_method:
            count += 1
    if count <= config.max_route_db_ops:
        return []
    return [
        Finding(
            rule="SOLID002",
            severity=severity,
            path=path,
            line=1,
            col=0,
            message=(
                f"Route file performs {count} direct DB ops "
                f"(max {config.max_route_db_ops}); move to service"
            ),
        )
    ]


def _imported_modules(node: ast.Import | ast.ImportFrom) -> list[str]:
    if isinstance(node, ast.Import):
        return [alias.name for alias in node.names]
    return [node.module] if node.module else []


def _check_solid003(path: Path, tree: ast.Module, severity: Severity) -> list[Finding]:
    findings: list[Finding] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            findings.extend(
                Finding(
                    rule="SOLID003",
                    severity=severity,
                    path=path,
                    line=node.lineno,
                    col=node.col_offset,
                    message=f"Model file should not import `{mod}`; inject config values",
                )
                for mod in _imported_modules(node)
                if "config" in mod.split(".") or "settings" in mod.split(".")
            )
        elif isinstance(node, ast.ClassDef):
            findings.extend(
                Finding(
                    rule="SOLID003",
                    severity=severity,
                    path=path,
                    line=child.lineno,
                    col=child.col_offset,
                    message=(
                        "Model method should not call `datetime.now()`/`date.today()`; inject clock"
                    ),
                )
                for child in ast.walk(node)
                if isinstance(child, ast.Call)
                and _dotted_name(child.func) in {"datetime.now", "date.today"}
            )
    return findings
