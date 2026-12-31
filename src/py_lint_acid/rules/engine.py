"""Dispatch of the single-file rules for each file."""

from __future__ import annotations

import ast
from collections.abc import Callable
from pathlib import Path

from py_lint.config import Config, matches_any_glob
from py_lint.models import Finding, Severity

from py_lint_acid.rules.migrations import _check_acid006
from py_lint_acid.rules.sessions import _check_acid009
from py_lint_acid.rules.solid import _check_solid002, _check_solid003
from py_lint_acid.rules.sqlite import _check_acid008
from py_lint_acid.rules.transactions import _check_acid002, _check_acid005, _check_fn_transactions


def _check_non_test_file(
    path: Path, source: str, tree: ast.Module, config: Config
) -> list[Finding]:
    findings: list[Finding] = _check_fn_transactions(
        path,
        tree,
        config.severity_for("ACID001"),
        config.severity_for("ACID003"),
        config.severity_for("ACID004"),
    )
    if (
        matches_any_glob(path, config.service_globs)
        and (sev := config.severity_for("ACID002")) is not None
    ):
        findings.extend(_check_acid002(path, tree, sev))
    checks: tuple[tuple[str, Callable[[Severity], list[Finding]]], ...] = (
        ("ACID005", lambda s: _check_acid005(path, tree, s)),
        ("ACID008", lambda s: _check_acid008(path, source, tree, s)),
        ("ACID009", lambda s: _check_acid009(path, tree, s)),
    )
    for rule_id, fn in checks:
        if (sev := config.severity_for(rule_id)) is not None:
            findings.extend(fn(sev))
    if (
        matches_any_glob(path, config.route_globs)
        and (sev := config.severity_for("SOLID002")) is not None
    ):
        findings.extend(_check_solid002(path, tree, config, sev))
    if (
        matches_any_glob(path, config.model_globs)
        and (sev := config.severity_for("SOLID003")) is not None
    ):
        findings.extend(_check_solid003(path, tree, sev))
    return findings


def check_file(path: Path, source: str, tree: ast.Module, config: Config) -> list[Finding]:
    """Run all single-file ACID and web-DB SOLID rules."""
    findings: list[Finding] = []
    is_test: bool = matches_any_glob(path, config.test_globs)
    is_migration: bool = matches_any_glob(path, config.migration_globs)

    if not is_test:
        findings.extend(_check_non_test_file(path, source, tree, config))

    if is_migration and (sev := config.severity_for("ACID006")) is not None:
        findings.extend(_check_acid006(path, tree, sev))

    return findings
