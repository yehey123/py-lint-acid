"""SQLAlchemy/Alembic/Postgres/SQLite ACID + FastAPI web-DB plugin for py-lint."""

from __future__ import annotations

import ast
from pathlib import Path

from py_lint.config import Config, LayerRule
from py_lint.models import Finding
from py_lint.plugins import API_VERSION

from py_lint_acid.rules import check_file, check_project_tenant_models


class AcidPlugin:
    """py-lint RulePlugin for database ACIDity and web-DB boundary hygiene."""

    name: str = "acid"
    api_version: int = API_VERSION
    default_error_rules: frozenset[str] = frozenset(
        {"ACID001", "ACID002", "ACID003", "ACID005", "ACID008", "ACID009"}
    )
    default_warning_rules: frozenset[str] = frozenset(
        {"ACID004", "ACID006", "ACID007", "SOLID002", "SOLID003"}
    )
    default_layers: tuple[LayerRule, ...] = (
        LayerRule("**/domain/**/*.py", ("fastapi", "starlette")),
        LayerRule("**/services/**/*.py", ("fastapi", "starlette")),
    )

    def check_file(
        self,
        path: Path,
        source: str,
        tree: ast.Module,
        config: Config,
    ) -> list[Finding]:
        """Run single-file ACID & ORM/route SOLID rules."""
        return check_file(path, source, tree, config)

    def check_project(
        self,
        files: dict[Path, tuple[str, ast.Module]],
        config: Config,
    ) -> list[Finding]:
        """Run project-wide multi-tenant model coverage rule (ACID007)."""
        return check_project_tenant_models(files, config)


__all__ = ["AcidPlugin"]
