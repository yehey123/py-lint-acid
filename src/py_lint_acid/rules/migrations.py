"""ACID006 Alembic migration checks: downgrade and nullable user_id."""

from __future__ import annotations

import ast
from pathlib import Path

from py_lint.models import Finding, Severity

from py_lint_acid.rules.helpers import _dotted_name, _has_str_arg, _kw_bool


def _is_pass_only_fn(fn: ast.FunctionDef) -> bool:
    stmts: list[ast.stmt] = [
        s for s in fn.body if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))
    ]
    return not stmts or all(isinstance(s, ast.Pass) for s in stmts)


def _check_acid006(path: Path, tree: ast.Module, severity: Severity) -> list[Finding]:
    findings: list[Finding] = []
    funcs: dict[str, ast.FunctionDef] = {
        n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)
    }
    downgrade: ast.FunctionDef | None = funcs.get("downgrade")
    if downgrade is None or _is_pass_only_fn(downgrade):
        findings.append(
            Finding(
                rule="ACID006",
                severity=severity,
                path=path,
                line=downgrade.lineno if downgrade else 1,
                col=0,
                message="Alembic migration is missing a real `downgrade()` implementation",
            )
        )
    upgrade: ast.FunctionDef | None = funcs.get("upgrade")
    if upgrade is None:
        return findings
    has_alter_not_null: bool = False
    nullable_adds: list[ast.Call] = []
    for node in ast.walk(upgrade):
        if not isinstance(node, ast.Call):
            continue
        name: str | None = _dotted_name(node.func)
        if (
            name == "op.alter_column"
            and _has_str_arg(node, "user_id")
            and _kw_bool(node, "nullable", False)
        ):
            has_alter_not_null = True
        elif name == "op.add_column":
            nullable_adds.extend(
                node
                for arg in node.args
                if isinstance(arg, ast.Call)
                and _dotted_name(arg.func) in {"sa.Column", "Column"}
                and _has_str_arg(arg, "user_id")
                and _kw_bool(arg, "nullable", True)
            )
    if not has_alter_not_null:
        findings.extend(
            Finding(
                rule="ACID006",
                severity=severity,
                path=path,
                line=c.lineno,
                col=c.col_offset,
                message=(
                    "`user_id` added with `nullable=True` without "
                    "`op.alter_column(..., nullable=False)`"
                ),
            )
            for c in nullable_adds
        )
    return findings
