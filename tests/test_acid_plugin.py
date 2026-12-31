"""Tests for py-lint-acid plugin."""

from __future__ import annotations

from pathlib import Path

from py_lint.config import Config
from py_lint.engine import analyze_files
from py_lint.models import Finding

from py_lint_acid import AcidPlugin


def _run(tmp_path: Path, rel: str, code: str) -> list[Finding]:
    target: Path = tmp_path / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(code, encoding="utf-8")
    findings, err = analyze_files(
        [target],
        Config(run_ruff=False),
        root=tmp_path,
        include_project_rules=False,
        run_ruff_check=False,
        plugins=[AcidPlugin()],
    )
    assert err is None
    return findings


def _rules(findings: list[Finding]) -> list[str]:
    return [f.rule for f in findings]


def test_acid001_two_commits(tmp_path: Path) -> None:
    code: str = "async def f(db):\n    await db.commit()\n    await db.commit()\n"
    assert "ACID001" in _rules(_run(tmp_path, "routes/a.py", code))


def test_acid002_rollback_in_service(tmp_path: Path) -> None:
    code: str = "async def debit(db):\n    await db.rollback()\n"
    assert "ACID002" in _rules(_run(tmp_path, "services/credits.py", code))


def test_acid003_db_and_external_io(tmp_path: Path) -> None:
    code: str = (
        "import httpx\nasync def approve(db):\n    await db.commit()\n    httpx.post('https://x')\n"
    )
    assert "ACID003" in _rules(_run(tmp_path, "routes/invite.py", code))
    non_db: str = (
        "import subprocess\ndef run():\n    s = set()\n    s.add(1)\n    subprocess.run(['ls'])\n"
    )
    assert "ACID003" not in _rules(_run(tmp_path, "util.py", non_db))


def test_acid004_toctou_without_and_with_lock(tmp_path: Path) -> None:
    bad: str = (
        "async def commit_stmt(db, sid):\n"
        "    row = await db.get(Stmt, sid)\n"
        "    if row.status != 'staged':\n"
        "        return\n"
        "    await db.commit()\n"
    )
    assert "ACID004" in _rules(_run(tmp_path, "routes/s.py", bad))
    good: str = (
        "async def commit_stmt(db, sid):\n"
        "    res = await db.execute(select(Stmt).with_for_update())\n"
        "    if res.status != 'staged':\n"
        "        return\n"
        "    await db.commit()\n"
    )
    assert "ACID004" not in _rules(_run(tmp_path, "routes/s.py", good))


def test_acid005_query_in_loop(tmp_path: Path) -> None:
    code: str = "async def f(db, items):\n    for x in items:\n        await db.get(Item, x)\n"
    assert "ACID005" in _rules(_run(tmp_path, "svc.py", code))


def test_acid006_migration_checks(tmp_path: Path) -> None:
    code: str = (
        "import sqlalchemy as sa\n"
        "from alembic import op\n"
        "def upgrade():\n"
        "    op.add_column('t', sa.Column('user_id', sa.Text(), nullable=True))\n"
    )
    rules: list[str] = _rules(_run(tmp_path, "alembic/versions/0001.py", code))
    assert rules.count("ACID006") == 2


def test_acid007_multi_tenant_models(tmp_path: Path) -> None:
    files: list[Path] = []
    for name, body in [
        ("models/a.py", "class A:\n    __tablename__ = 'a'\n    user_id: int\n"),
        ("models/b.py", "class B:\n    __tablename__ = 'b'\n    user_id: int\n"),
        ("models/c.py", "class C:\n    __tablename__ = 'c'\n    name: str\n"),
        ("models/u.py", "class U:\n    __tablename__ = 'users'\n    email: str\n"),
    ]:
        p: Path = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
        files.append(p)
    findings, err = analyze_files(
        files, Config(run_ruff=False), root=tmp_path, run_ruff_check=False, plugins=[AcidPlugin()]
    )
    assert err is None
    acid007: list[Finding] = [f for f in findings if f.rule == "ACID007"]
    assert len(acid007) == 1
    assert "models/c.py" in acid007[0].path.as_posix()


def test_acid008_and_acid009(tmp_path: Path) -> None:
    sqlite_code: str = (
        "import aiosqlite\n"
        "async def f(p):\n"
        "    async with aiosqlite.connect(p) as c1:\n        pass\n"
        "    async with aiosqlite.connect(p) as c2:\n        pass\n"
    )
    assert _rules(_run(tmp_path, "cache.py", sqlite_code)).count("ACID008") == 2

    guc_code: str = "SQL = \"SELECT set_config('app.user_id', :uid, false)\"\n"
    assert "ACID009" in _rules(_run(tmp_path, "db/session.py", guc_code))


def test_solid001_layer_preset_and_solid002_solid003(tmp_path: Path) -> None:
    assert "SOLID001" in _rules(
        _run(tmp_path, "domain/svc.py", "from fastapi import HTTPException\n")
    )
    fat_route: str = "async def f(db):\n" + "    await db.execute(select(X))\n" * 8
    assert "SOLID002" in _rules(_run(tmp_path, "routes/tx.py", fat_route))
    model: str = (
        "from datetime import datetime\n"
        "from src.core.config import settings\n"
        "class User:\n"
        "    def locked(self):\n"
        "        return datetime.now()\n"
    )
    assert _rules(_run(tmp_path, "models/user.py", model)).count("SOLID003") == 2
