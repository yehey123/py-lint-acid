"""ACID transaction, N+1, migration, SQLite, multi-tenant, and web-DB SOLID rules."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from py_lint.config import Config, matches_any_glob
from py_lint.models import Finding, Severity

_DB_MUTATION_ATTRS = frozenset({"commit", "flush", "add", "with_for_update"})
_EXT_IO_PREFIXES = ("httpx.", "requests.", "smtplib.", "subprocess.")
_SEND_IO_KEYWORDS = ("email", "mail", "webhook", "sms")
_TOCTOU_ATTRS = frozenset({"status", "reversed_by", "failed_login_count", "balance"})
_ROUNDTRIP_ATTRS = frozenset({"execute", "get", "scalar", "scalars"})
_DB_OBJ_NAMES = frozenset({"db", "session", "sess", "conn", "tx", "uow"})
_DIRECT_DB_FUNCS = frozenset({"select", "insert", "update", "delete"})
_DIRECT_DB_METHODS = frozenset({"execute", "add", "commit", "flush", "delete"})
_SET_CONFIG_FALSE_RE = re.compile(
    r"set_config\s*\(\s*['\"][^'\"]+['\"]\s*,[^,]+,\s*false\s*\)",
    re.IGNORECASE,
)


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


def _is_db_mutation_call(call: ast.Call) -> bool:
    if not isinstance(call.func, ast.Attribute):
        return False
    if call.func.attr == "with_for_update":
        return True
    return call.func.attr in _DB_MUTATION_ATTRS and _is_db_receiver(call.func.value)


def _is_external_io_call(call: ast.Call) -> bool:
    name = _dotted_name(call.func)
    if name is None:
        return False
    if name.startswith(_EXT_IO_PREFIXES):
        return True
    leaf = name.split(".")[-1]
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
    has_lock = any(
        isinstance(c.func, ast.Attribute) and c.func.attr == "with_for_update" for c in calls
    )
    if has_lock or _has_atomic_update_where(calls):
        return False
    has_read = any(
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
        calls = [n for n in ast.walk(node) if isinstance(n, ast.Call)]
        commits = [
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


def _has_str_arg(call: ast.Call, value: str) -> bool:
    return any(isinstance(a, ast.Constant) and a.value == value for a in call.args)


def _kw_bool(call: ast.Call, key: str, expected: bool) -> bool:
    return any(
        kw.arg == key and isinstance(kw.value, ast.Constant) and kw.value.value is expected
        for kw in call.keywords
    )


def _is_pass_only_fn(fn: ast.FunctionDef) -> bool:
    stmts = [
        s for s in fn.body if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))
    ]
    return not stmts or all(isinstance(s, ast.Pass) for s in stmts)


def _check_acid006(path: Path, tree: ast.Module, severity: Severity) -> list[Finding]:
    findings: list[Finding] = []
    funcs = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}
    downgrade = funcs.get("downgrade")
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
    upgrade = funcs.get("upgrade")
    if upgrade is None:
        return findings
    has_alter_not_null = False
    nullable_adds: list[ast.Call] = []
    for node in ast.walk(upgrade):
        if not isinstance(node, ast.Call):
            continue
        name = _dotted_name(node.func)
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
    connects = [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr == "connect"
    ]
    if not connects:
        return []
    findings: list[Finding] = []
    low = source.lower()
    if "wal" not in low or "busy_timeout" not in low:
        first = connects[0]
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
        fn_connects = [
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


def _check_solid002(
    path: Path, tree: ast.Module, config: Config, severity: Severity
) -> list[Finding]:
    count = 0
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        is_db_func = isinstance(node.func, ast.Name) and node.func.id in _DIRECT_DB_FUNCS
        is_db_method = (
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
    has_user_id = False
    for stmt in cls.body:
        name = _stmt_tablename(stmt)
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
    severity = config.severity_for("ACID007")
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

    tenant_count = sum(1 for _, _, _, has_uid in models if has_uid)
    should_enforce = (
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


def _check_non_test_file(
    path: Path, source: str, tree: ast.Module, config: Config
) -> list[Finding]:
    findings = _check_fn_transactions(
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
    for rule_id, fn in (
        ("ACID005", lambda s: _check_acid005(path, tree, s)),
        ("ACID008", lambda s: _check_acid008(path, source, tree, s)),
        ("ACID009", lambda s: _check_acid009(path, tree, s)),
    ):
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
    is_test = matches_any_glob(path, config.test_globs)
    is_migration = matches_any_glob(path, config.migration_globs)

    if not is_test:
        findings.extend(_check_non_test_file(path, source, tree, config))

    if is_migration and (sev := config.severity_for("ACID006")) is not None:
        findings.extend(_check_acid006(path, tree, sev))

    return findings
