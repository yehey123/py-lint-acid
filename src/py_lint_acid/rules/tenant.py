"""ACID007 multi-tenant model coverage check."""

from __future__ import annotations

import ast
from pathlib import Path

from py_lint.config import Config, matches_any_glob
from py_lint.models import Finding, Severity

from py_lint_acid.rules.helpers import _dotted_name, _has_str_arg


def _stmt_tablename(stmt: ast.stmt) -> str | None:
    if not isinstance(stmt, ast.Assign):
        return None
    if isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
        for target in stmt.targets:
            if isinstance(target, ast.Name) and target.id == "__tablename__":
                return stmt.value.value
    return None


def _stmt_has_user_id(stmt: ast.stmt) -> bool:
    if isinstance(stmt, ast.Assign):
        return any(isinstance(t, ast.Name) and t.id == "user_id" for t in stmt.targets)
    if isinstance(stmt, ast.AnnAssign):
        return isinstance(stmt.target, ast.Name) and stmt.target.id == "user_id"
    return (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Call)
        and _dotted_name(stmt.value.func) in {"Column", "sa.Column"}
        and _has_str_arg(stmt.value, "user_id")
    )


def _extract_model_info(cls: ast.ClassDef) -> tuple[str | None, bool]:
    tablename: str | None = None
    has_user_id: bool = False
    for stmt in cls.body:
        name: str | None = _stmt_tablename(stmt)
        if name is not None:
            tablename = name
        if _stmt_has_user_id(stmt):
            has_user_id = True
    return tablename, has_user_id


def check_project_tenant_models(
    files: dict[Path, tuple[str, ast.Module]],
    config: Config,
) -> list[Finding]:
    """ACID007: ensure multi-tenant SQLAlchemy models define `user_id`."""
    severity: Severity | None = config.severity_for("ACID007")
    if severity is None:
        return []
    models: list[tuple[Path, ast.ClassDef, str, bool]] = []
    for path, (_, tree) in files.items():
        if not matches_any_glob(path, config.model_globs):
            continue
        for node in tree.body:
            if not isinstance(node, ast.ClassDef):
                continue
            tablename, has_uid = _extract_model_info(node)
            if tablename is not None:
                models.append((path, node, tablename, has_uid))

    tenant_count: int = sum(1 for _, _, _, has_uid in models if has_uid)
    should_enforce: bool = (
        config.enforce_tenant_models
        if config.enforce_tenant_models is not None
        else tenant_count >= 2
    )
    if not should_enforce:
        return []

    return [
        Finding(
            rule="ACID007",
            severity=severity,
            path=path,
            line=cls.lineno,
            col=cls.col_offset,
            message=f"Model `{cls.name}` (`{table}`) is missing `user_id` tenant column",
        )
        for path, cls, table, has_uid in models
        if not has_uid and table not in config.tenant_tables_ignore
    ]
