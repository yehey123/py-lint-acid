# py-lint-acid

`py-lint` plugin enforcing **ACID database safety** and **web/ORM layer boundaries** for SQLAlchemy, Alembic, Postgres, SQLite, and FastAPI projects.

Registers automatically via entry point `py_lint.plugins` (`acid = "py_lint_acid:AcidPlugin"`).

## Rules
- **Errors:** `ACID001` (multi-commit), `ACID002` (service `.rollback()`), `ACID003` (DB mutation + external I/O), `ACID005` (N+1 loop query), `ACID008` (SQLite WAL/`busy_timeout` & split connects), `ACID009` (Postgres session-level `set_config(..., false)`), plus default `SOLID001` layer preset (`domain/` & `services/` forbid `fastapi`/`starlette`).
- **Warnings:** `ACID004` (read-check-modify without `with_for_update()`), `ACID006` (Alembic downgrade & nullable `user_id`), `ACID007` (multi-tenant model missing `user_id`), `SOLID002` (fat routes), `SOLID003` (ORM model coupled to config/clock).
