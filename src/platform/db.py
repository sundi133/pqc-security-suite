"""Database backend for the Control Plane: SQLite (single-tenant, air-gapped) or Postgres (SaaS).

The store writes portable SQL with `?` placeholders and `ON CONFLICT` upserts; this module
adapts it to the selected backend:

  * SQLite  — default; `PQC_DB_PATH` (or an explicit path). WAL mode, one connection per call.
  * Postgres — when `DATABASE_URL` (or `PQC_DATABASE_URL`) is a postgres:// URL. Uses psycopg 3
               with a small connection pool (psycopg_pool) when available.

Rows behave like mappings on both backends (`row["col"]`, `dict(row)`).
"""
from __future__ import annotations

import os
import re
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path

try:  # Postgres support is optional so air-gapped SQLite installs need no extra packages
    import psycopg
    from psycopg.rows import dict_row

    try:
        from psycopg_pool import ConnectionPool
    except Exception:  # noqa: BLE001
        ConnectionPool = None  # type: ignore[assignment]
except Exception:  # noqa: BLE001
    psycopg = None  # type: ignore[assignment]
    dict_row = None  # type: ignore[assignment]
    ConnectionPool = None  # type: ignore[assignment]


INTEGRITY_ERRORS: tuple[type[BaseException], ...] = (sqlite3.IntegrityError,)
if psycopg is not None:
    INTEGRITY_ERRORS = (sqlite3.IntegrityError, psycopg.IntegrityError)


def database_url_from_env() -> str:
    for key in ("PQC_DATABASE_URL", "DATABASE_URL"):
        raw = os.environ.get(key, "").strip()
        if raw.startswith(("postgres://", "postgresql://")):
            return raw
    return ""


def _to_pg(sql: str) -> str:
    # Literal '%' must be doubled for psycopg's paramstyle; then map qmark placeholders.
    return sql.replace("%", "%%").replace("?", "%s")


class _PgConn:
    """Adapts a psycopg connection to the sqlite3-style `conn.execute(sql, params)` the store uses."""

    def __init__(self, conn):
        self._conn = conn

    def execute(self, sql: str, params=()):
        return self._conn.execute(_to_pg(sql), tuple(params))


class Database:
    def __init__(self, *, path: str | Path | None = None, url: str | None = None):
        self.url = (url or "").strip()
        self.backend = "postgres" if self.url else "sqlite"
        self.path: Path | None = None
        self._pool = None
        self._lock = threading.Lock()
        if self.backend == "postgres":
            if psycopg is None:
                raise RuntimeError(
                    "DATABASE_URL points at Postgres but psycopg is not installed (pip install 'psycopg[binary,pool]')."
                )
            if self.url.startswith("postgres://"):
                self.url = "postgresql://" + self.url[len("postgres://"):]
            if ConnectionPool is not None:
                max_size = int(os.environ.get("PQC_DB_POOL_SIZE", "10") or 10)
                self._pool = ConnectionPool(
                    self.url, min_size=1, max_size=max_size, kwargs={"row_factory": dict_row}, open=True,
                )
        else:
            self.path = Path(path)
            self.path.parent.mkdir(parents=True, exist_ok=True)

    @property
    def is_postgres(self) -> bool:
        return self.backend == "postgres"

    @contextmanager
    def connect(self):
        if self.backend == "sqlite":
            conn = sqlite3.connect(str(self.path), timeout=10.0)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA busy_timeout=5000")
            conn.execute("PRAGMA foreign_keys=OFF")
            try:
                yield conn
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
            finally:
                conn.close()
            return

        if self._pool is not None:
            with self._pool.connection() as pconn:  # commits on success, rolls back on error
                yield _PgConn(pconn)
            return
        pconn = psycopg.connect(self.url, row_factory=dict_row)
        try:
            yield _PgConn(pconn)
            pconn.commit()
        except BaseException:
            pconn.rollback()
            raise
        finally:
            pconn.close()

    def executescript(self, conn, script: str) -> None:
        if self.backend == "sqlite":
            conn.executescript(script)
            return
        ddl = re.sub(r"\bREAL\b", "DOUBLE PRECISION", script)
        for stmt in ddl.split(";"):
            if stmt.strip():
                conn._conn.execute(stmt)

    def columns(self, conn, table: str) -> list[str]:
        if self.backend == "sqlite":
            return [r["name"] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()]
        rows = conn.execute(
            "SELECT column_name FROM information_schema.columns WHERE table_name = ? ORDER BY ordinal_position",
            (table,),
        ).fetchall()
        return [r["column_name"] for r in rows]

    def table_exists(self, conn, table: str) -> bool:
        if self.backend == "sqlite":
            return conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
            ).fetchone() is not None
        return conn.execute(
            "SELECT 1 FROM information_schema.tables WHERE table_name = ?", (table,)
        ).fetchone() is not None

    def close(self) -> None:
        if self._pool is not None:
            self._pool.close()
