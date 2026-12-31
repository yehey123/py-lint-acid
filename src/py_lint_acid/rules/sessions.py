"""ACID009 Postgres session-level set_config checks."""

from __future__ import annotations

import ast
from pathlib import Path

from py_lint.models import Finding, Severity

from py_lint_acid.rules.constants import _SET_CONFIG_FALSE_RE


def _check_acid009(path: Path, tree: ast.Module, severity: Severity) -> list[Finding]:
    return [
        Finding(
            rule="ACID009",
            severity=severity,
            path=path,
            line=node.lineno,
            col=node.col_offset,
            message=(
                "`set_config(..., false)` leaks session-level GUC across pooled "
                "connections; use `true`"
            ),
        )
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and _SET_CONFIG_FALSE_RE.search(node.value)
    ]
