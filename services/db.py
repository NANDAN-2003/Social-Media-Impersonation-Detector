"""Dual SQLite and PostgreSQL connection helper for local and Vercel deployments."""

from __future__ import annotations

import logging
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Optional, Sequence

logger = logging.getLogger(__name__)

try:
    import psycopg  # type: ignore

    _PSYCOPG_AVAILABLE = True
except ImportError:
    psycopg = None  # type: ignore
    _PSYCOPG_AVAILABLE = False


def is_postgres_url(database_url: str) -> bool:
    """Return True if database_url points to a PostgreSQL server."""
    lowered = (database_url or "").strip().lower()
    return lowered.startswith("postgresql://") or lowered.startswith("postgres://")


class _CursorResult:
    """Minimal cursor wrapper normalizing fetchone/fetchall across sqlite3 and psycopg."""

    def __init__(self, cursor: Any) -> None:
        self._cursor = cursor

    def fetchone(self) -> Any:
        return self._cursor.fetchone()

    def fetchall(self) -> list[Any]:
        return self._cursor.fetchall()


class _DbConnection:
    """Unified query adapter translating '?' placeholders to '%s' for PostgreSQL."""

    def __init__(self, raw_conn: Any, postgres: bool) -> None:
        self._conn = raw_conn
        self.postgres = postgres

    def execute(self, sql: str, params: Sequence[Any] = ()) -> _CursorResult:
        query = sql.replace("?", "%s") if self.postgres else sql
        cur = self._conn.execute(query, tuple(params))
        return _CursorResult(cur)


class DatabaseBackend:
    """Provides transactional connections backed by PostgreSQL (Neon) or local SQLite."""

    def __init__(
        self,
        db_path: Optional[Path] = None,
        database_url: str = "",
    ) -> None:
        self.database_url = (database_url or "").strip()
        self.is_postgres = is_postgres_url(self.database_url)
        self.db_path = Path(db_path) if db_path else None
        if self.is_postgres and not _PSYCOPG_AVAILABLE:
            raise RuntimeError(
                "psycopg is required when DATABASE_URL/POSTGRES_URL is set."
            )

    @property
    def enabled(self) -> bool:
        return self.is_postgres or self.db_path is not None

    @contextmanager
    def connect(self) -> Iterator[_DbConnection]:
        if self.is_postgres:
            assert psycopg is not None
            conn = psycopg.connect(self.database_url, connect_timeout=10)
            try:
                yield _DbConnection(conn, postgres=True)
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()
        else:
            if self.db_path is None:
                raise RuntimeError("No SQLite db_path or PostgreSQL database_url configured.")
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(self.db_path), timeout=10)
            try:
                conn.execute("PRAGMA journal_mode=WAL")
                yield _DbConnection(conn, postgres=False)
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()
