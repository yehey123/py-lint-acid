"""Shared AST helpers for the rule modules."""

from __future__ import annotations

import ast

from py_lint_acid.rules.constants import _DB_OBJ_NAMES


def _dotted_name(node: ast.AST) -> str | None:
    parts: list[str] = []
    cur: ast.AST = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return None


def _is_db_receiver(node: ast.AST) -> bool:
    if isinstance(node, ast.Name):
        return node.id in _DB_OBJ_NAMES or node.id.endswith(("_db", "_session"))
    if isinstance(node, ast.Attribute):
        return node.attr.lstrip("_") in _DB_OBJ_NAMES
    return False


def _has_str_arg(call: ast.Call, value: str) -> bool:
    return any(isinstance(a, ast.Constant) and a.value == value for a in call.args)


def _kw_bool(call: ast.Call, key: str, expected: bool) -> bool:
    return any(
        kw.arg == key and isinstance(kw.value, ast.Constant) and kw.value.value is expected
        for kw in call.keywords
    )
